#!/usr/bin/env node
/**
 * pay-fetch.mjs - pay an x402 endpoint on Base mainnet and save the artifact.
 *
 * This is the reference client for the LaunchForce Verified Filings. It does
 * the whole x402 dance for you:
 *
 *   1. GET the resource with no payment  ->  402 + `PAYMENT-REQUIRED` header
 *   2. decode that header, pick the USDC/Base offer, check the price
 *   3. sign an EIP-3009 `TransferWithAuthorization` with your wallet
 *   4. retry with `PAYMENT-SIGNATURE` (v2) and, if the server is v1-only,
 *      `X-PAYMENT`
 *   5. write the artifact body and print the settlement receipt
 *
 * No private key ever leaves this process; nothing is settled unless the
 * facilitator verifies the authorization. A failed settlement moves no USDC.
 *
 * Setup (one time):
 *   cd scripts
 *   npm install
 *
 * Usage:
 *   export EVM_PRIVATE_KEY=0x...            # a Base wallet holding >= $0.20 USDC
 *   node pay-fetch.mjs --url "$API/v1/forensics/quality/AAPL" --out quality-AAPL.json
 *   node pay-fetch.mjs --url "$API/v1/forensics/redline/AAPL" --max-usdc 0.15
 *   node pay-fetch.mjs --url "$API/v1/forensics/dilution/AAPL" --print-challenge
 *
 * Flags:
 *   --url URL              resource to pay for (required)
 *   --out PATH             write the artifact to PATH (default: stdout)
 *   --max-usdc NUM         refuse to pay more than NUM USDC (default: 1.00)
 *   --key 0x...            wallet key (default: env EVM_PRIVATE_KEY)
 *   --print-challenge      only decode and print the 402 challenge, then exit
 *   --timeout-ms NUM       per-request timeout (default: 30000)
 *   --quiet                no progress lines on stderr
 *
 * Exit codes: 0 ok, 1 payment/verification failed, 2 usage or setup error.
 *
 * The wallet must hold USDC on Base (eip155:8453):
 * usdc 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913
 */

import { randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import { verifyArtifactBody } from "./verify.mjs";
import process from "node:process";

const USDC_BASE = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const NETWORK = "eip155:8453";
const CHAIN_ID = 8453;

const EIP712_DOMAIN = {
  name: "USD Coin",
  version: "2",
  chainId: CHAIN_ID,
  verifyingContract: USDC_BASE,
};

// EIP-3009 TransferWithAuthorization, as USDC defines it.
const TRANSFER_WITH_AUTHORIZATION_TYPES = {
  TransferWithAuthorization: [
    { name: "from", type: "address" },
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "validAfter", type: "uint256" },
    { name: "validBefore", type: "uint256" },
    { name: "nonce", type: "bytes32" },
  ],
};

const log = (...args) => process.stderr.write(`pay-fetch: ${args.join(" ")}\n`);
const fail = (code, message) => {
  log(message);
  process.exit(code);
};

function parseArgs(argv) {
  const options = {
    url: "",
    out: "",
    maxUsdc: 1.0,
    key: process.env.EVM_PRIVATE_KEY || "",
    mnemonicFile: "",
    mnemonicIndex: 0,
    expectAddress: "",
    printChallenge: false,
    timeoutMs: 30000,
    quiet: false,
    noVerify: false,
    baseUrl: "",
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      const value = argv[i + 1];
      if (value === undefined) fail(2, `${arg} needs a value`);
      i += 1;
      return value;
    };
    switch (arg) {
      case "--url": options.url = next(); break;
      case "--out": options.out = next(); break;
      case "--max-usdc": options.maxUsdc = Number(next()); break;
      case "--key": options.key = next(); break;
      // Pay straight from a wallet's recovery phrase, derived locally. Nothing is
      // exported and no third-party wallet is needed.
      case "--mnemonic-file": options.mnemonicFile = next(); break;
      case "--mnemonic-index": options.mnemonicIndex = Number(next()); break;
      case "--expect-address": options.expectAddress = next(); break;
      case "--timeout-ms": options.timeoutMs = Number(next()); break;
      case "--print-challenge": options.printChallenge = true; break;
      case "--quiet": options.quiet = true; break;
      // Escape hatch for debugging only; default is to verify provenance.
      case "--no-verify": options.noVerify = true; break;
      case "-h":
      case "--help": usage(); process.exit(0); break;
      default:
        fail(2, `unknown flag: ${arg} (try --help)`);
    }
  }
  if (!options.url) fail(2, "missing --url");
  if (!options.baseUrl) {
    try {
      options.baseUrl = new URL(options.url).origin;
    } catch {
      fail(2, `--url is not a URL: ${options.url}`);
    }
  }
  if (!Number.isFinite(options.maxUsdc) || options.maxUsdc <= 0) fail(2, "--max-usdc must be a positive number");
  return options;
}

function usage() {
  const text = `${process.argv[1]} - pay an x402 resource on Base and save it

  node pay-fetch.mjs --url <URL> [--out PATH] [--max-usdc 0.15]
                     [--mnemonic-file PATH [--expect-address 0x..] | --mnemonic-index N]
                     [--key 0x..] [--print-challenge] [--quiet] [--no-verify]

  Pays a forensic artifact over x402 (Base mainnet USDC), then VERIFIES it
  before saving: canonical sha256 against the artifact's own digest and the
  Worker's X-Artifact-Sha256, plus the Ed25519 signature against /v1/keys.
  Exit code 1 and no file written if verification fails.
  --no-verify skips the check (debugging only).`;
  process.stdout.write(text + "\n");
}

function decodeBase64Json(value, label) {
  let parsed;
  try {
    parsed = JSON.parse(Buffer.from(String(value), "base64").toString("utf8"));
  } catch (error) {
    fail(1, `${label} is not base64 JSON: ${error.message}`);
  }
  return parsed;
}

function pickOffer(challenge) {
  const accepts = Array.isArray(challenge.accepts) ? challenge.accepts : [];
  if (accepts.length === 0) fail(1, "402 challenge has no accepts[] — is this an x402 endpoint?");
  const match = accepts.find(
    (offer) =>
      String(offer.network).toLowerCase() === NETWORK &&
      String(offer.asset).toLowerCase() === USDC_BASE,
  );
  if (!match) {
    const seen = accepts.map((o) => `${o.network}/${o.asset}`).join(", ");
    fail(1, `no Base USDC offer in challenge (saw: ${seen})`);
  }
  return match;
}

async function fetchWithTimeout(url, init, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal, redirect: "follow" });
  } finally {
    clearTimeout(timer);
  }
}

async function readChallenge(response) {
  // v2: PAYMENT-REQUIRED header. v1: JSON body with { x402Version, accepts }.
  const header = response.headers.get("payment-required");
  if (header) return decodeBase64Json(header, "PAYMENT-REQUIRED header");
  const bodyText = await response.text();
  try {
    const body = JSON.parse(bodyText);
    if (Array.isArray(body.accepts)) return body;
    if (body.error) fail(1, `402 without a challenge: ${JSON.stringify(body.error)}`);
  } catch {
    // fall through to the generic message below
  }
  fail(1, `402 without a decodable PAYMENT-REQUIRED header or x402 body: ${bodyText.slice(0, 300)}`);
}

async function main() {
  const options = parseArgs(process.argv.slice(2));

  let privateKeyToAccount;
  try {
    ({ privateKeyToAccount } = await import("viem/accounts"));
  } catch {
    fail(2, "viem is not installed — run `npm install` in scripts");
  }
  let account;
  if (options.mnemonicFile) {
    const { mnemonicToAccount } = await import("viem/accounts");
    const { readFileSync } = await import("node:fs");
    let mnemonic;
    try {
      mnemonic = readFileSync(options.mnemonicFile, "utf8").trim();
    } catch (error) {
      fail(2, `cannot read --mnemonic-file: ${error.message}`);
    }
    if (!mnemonic) fail(2, "--mnemonic-file is empty");

    // Pick the account whose address matches --expect-address, else --mnemonic-index.
    let chosen = null;
    if (options.expectAddress) {
      const want = options.expectAddress.toLowerCase();
      for (let i = 0; i < 20; i += 1) {
        const candidate = mnemonicToAccount(mnemonic, { addressIndex: i });
        if (candidate.address.toLowerCase() === want) {
          chosen = candidate;
          if (!options.quiet) log(`mnemonic: matched ${candidate.address} at account index ${i}`);
          break;
        }
      }
      if (!chosen) fail(2, `no account derived from that phrase matches ${options.expectAddress} (checked indexes 0-19)`);
    } else {
      chosen = mnemonicToAccount(mnemonic, { addressIndex: options.mnemonicIndex });
      if (!options.quiet) log(`mnemonic: using account index ${options.mnemonicIndex} -> ${chosen.address}`);
    }
    account = chosen;
  } else {
    if (!options.key) fail(2, "no wallet key: set EVM_PRIVATE_KEY, pass --key, or use --mnemonic-file");
    try {
      account = privateKeyToAccount(options.key.startsWith("0x") ? options.key : `0x${options.key}`);
    } catch (error) {
      fail(2, `invalid wallet key: ${error.message}`);
    }
  }

  const baseHeaders = { accept: "application/json", "user-agent": "forensic-skill/1.0" };

  if (!options.quiet) log(`GET ${options.url} (unpaid)`);
  let response = await fetchWithTimeout(options.url, { method: "GET", headers: baseHeaders }, options.timeoutMs);

  if (response.status === 200) {
    if (!options.quiet) log("resource is free or cached — no payment needed");
    return save(options, response, null);
  }
  if (response.status !== 402) {
    const body = await response.text();
    fail(1, `unexpected HTTP ${response.status}: ${body.slice(0, 300)}`);
  }

  const challenge = await readChallenge(response);
  if (options.printChallenge) {
    const offer = pickOffer(challenge);
    process.stdout.write(JSON.stringify({ challenge, chosen_offer: offer }, null, 2) + "\n");
    return;
  }

  const offer = pickOffer(challenge);
  // v2 challenges quote `amount`; older servers use maxAmountRequired.
  const priceUnits = BigInt(offer.amount ?? offer.maxAmountRequired);
  const maxUnits = BigInt(Math.round(options.maxUsdc * 1_000_000));
  if (priceUnits > maxUnits) {
    fail(1, `price is ${Number(priceUnits) / 1e6} USDC, above --max-usdc ${options.maxUsdc}`);
  }
  if (!offer.payTo || !/^0x[0-9a-fA-F]{40}$/.test(offer.payTo)) {
    fail(1, `challenge has no usable payTo address (got ${offer.payTo})`);
  }
  if (!options.quiet) log(`402 -> paying ${Number(priceUnits) / 1e6} USDC to ${offer.payTo} as ${account.address}`);

  const nonce = `0x${randomBytes(32).toString("hex")}`;
  const validBefore = BigInt(Math.floor(Date.now() / 1000) + 600); // covers settlement latency
  const authorization = {
    from: account.address,
    to: offer.payTo,
    value: priceUnits.toString(),
    validAfter: "0",
    validBefore: validBefore.toString(),
    nonce,
  };

  let signature;
  try {
    signature = await account.signTypedData({
      domain: EIP712_DOMAIN,
      types: TRANSFER_WITH_AUTHORIZATION_TYPES,
      primaryType: "TransferWithAuthorization",
      message: {
        from: account.address,
        to: offer.payTo,
        value: priceUnits,
        validAfter: 0n,
        validBefore,
        nonce,
      },
    });
  } catch (error) {
    fail(1, `could not sign the payment authorization: ${error.message}`);
  }

  // x402 v2 wire shape: the payload echoes the accepted requirements as
  // `accepted` (CDP's facilitator rejects a payload without it) and requirements
  // use `amount` rather than `maxAmountRequired`. Our resource server translates
  // as needed, so this stays compatible with v1-style sellers too.
  const paymentPayload = {
    x402Version: 2,
    scheme: offer.scheme || "exact",
    network: NETWORK,
    accepted: {
      scheme: offer.scheme || "exact",
      network: offer.network || NETWORK,
      asset: offer.asset,
      amount: String(offer.amount ?? offer.maxAmountRequired),
      payTo: offer.payTo,
      maxTimeoutSeconds: Number(offer.maxTimeoutSeconds ?? 60),
      ...(offer.extra ? { extra: offer.extra } : {}),
    },
    payload: { signature, authorization },
  };
  const encodedPayment = Buffer.from(JSON.stringify(paymentPayload)).toString("base64");

  if (!options.quiet) log("retrying with PAYMENT-SIGNATURE");
  response = await fetchWithTimeout(
    options.url,
    { method: "GET", headers: { ...baseHeaders, "PAYMENT-SIGNATURE": encodedPayment } },
    options.timeoutMs,
  );

  // Older deployments only accept the v1 header name. Same payload.
  if (response.status === 402) {
    if (!options.quiet) log("still 402 — retrying with v1 X-PAYMENT header");
    response = await fetchWithTimeout(
      options.url,
      { method: "GET", headers: { ...baseHeaders, "X-PAYMENT": encodedPayment } },
      options.timeoutMs,
    );
  }

  if (response.status === 422) {
    const body = await response.text();
    fail(1, `HTTP 422 — the ticker is not covered by this deployment: ${body.slice(0, 300)}`);
  }
  if (!response.ok) {
    const body = await response.text();
    fail(1, `payment rejected: HTTP ${response.status} ${body.slice(0, 300)}`);
  }

  return save(options, response, offer);
}

async function fetchPublishedKey(baseUrl) {
  try {
    const res = await fetch(`${baseUrl.replace(/\/$/, "")}/v1/keys`);
    if (!res.ok) return null;
    const body = await res.json();
    return typeof body.public_key === "string" && body.public_key.length > 0 ? body : null;
  } catch {
    return null;
  }
}

async function save(options, response, offer) {
  const body = await response.text();
  const receiptHeader = response.headers.get("payment-response");
  const artifactSha = response.headers.get("x-artifact-sha256");

  // Verify provenance before we write or print anything. A paid 200 that fails
  // this check is not an artifact we should hand to a user.
  if (!options.noVerify) {
    const keyDoc = await fetchPublishedKey(options.baseUrl || BASE_URL);
    const result = verifyArtifactBody(body, artifactSha, keyDoc?.public_key ?? null);
    if (!result.ok) {
      fail(1, `ARTIFACT VERIFICATION FAILED: ${result.reason}. Bytes were not saved. Re-run with --no-verify only if you accept unverified data.`);
    }
    if (!options.quiet) {
      log(result.signatureOk === true
        ? `verified: canonical sha256 + Ed25519 signature (key ${keyDoc?.key_id ?? "?"})`
        : `verified: canonical sha256 (no published key; signature NOT checked)`);
    }
  } else if (!options.quiet) {
    log("WARNING: --no-verify set; artifact provenance was not checked");
  }

  if (options.out) {
    writeFileSync(options.out, body);
    if (!options.quiet) log(`saved ${body.length} bytes -> ${options.out}`);
  } else {
    process.stdout.write(body + (body.endsWith("\n") ? "" : "\n"));
  }

  if (artifactSha && !options.quiet) log(`X-Artifact-Sha256: ${artifactSha}`);
  if (receiptHeader) {
    const receipt = decodeBase64Json(receiptHeader, "PAYMENT-RESPONSE header");
    if (!options.quiet) {
      log(`receipt: success=${receipt.success} tx=${receipt.transaction || "n/a"} network=${receipt.network || "?"}`);
    }
    if (receipt.success === false) fail(1, "settlement did not succeed — no USDC moved, no artifact delivered");
  } else if (!options.quiet) {
    log("no PAYMENT-RESPONSE header (free/cached response, or a v1 server)");
  }

  if (options.out && !options.quiet) {
    log(`verify it: node scripts/verify.mjs ${options.out}`);
  }
  return 0;
}

main().catch((error) => fail(1, error && error.message ? error.message : String(error)));
