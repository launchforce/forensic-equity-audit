# Forensic equity audit — a free agent skill for SEC filings

[![ci](https://github.com/launchforce/forensic-equity-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/launchforce/forensic-equity-audit/actions/workflows/ci.yml)

A Claude Code / OpenCode / Goose skill that turns a ticker into an evidence-backed
forensic screen of a US public company, using five deterministic SEC-derived
artifacts bought one call at a time over [x402](https://x402.org) in USDC on Base.

**The skill is free. The data costs $0.05–$0.20 per check; a full audit is $0.65.**
No API key, no account, no subscription. Every artifact is Ed25519-signed and can
be verified offline.

Built and operated by [LaunchForce](https://launchforce.com) — live at
`https://filings.launchforce.com`.

## What it answers

| Endpoint | Price | Question |
| --- | --- | --- |
| `GET /v1/forensics/quality/{TICKER}` | $0.05 | Is earnings quality deteriorating? Beneish M-Score, accruals, DSO/DIO drift, tax-rate anomaly, debt maturities |
| `GET /v1/forensics/dilution/{TICKER}` | $0.10 | Is stock comp eating the buyback? Share count, burn, buyback efficiency |
| `GET /v1/forensics/redline/{TICKER}` | $0.15 | What changed in Risk Factors / MD&A since the last filing? |
| `GET /v1/forensics/segments/{TICKER}` | $0.15 | Did segment definitions change, and what does that hide? |
| `GET /v1/forensics/incentives/{TICKER}` | $0.20 | What are executives paid for, and what is excluded from their bonus metrics? |

Coverage is **219 US filers × 5 endpoints = 1,095 artifacts** as of 2026-12-01.
The free, authoritative list is `GET /v1/index`; never pay for a ticker that is
not there.

MCP: `POST /mcp` exposes the same five as paid tools (`forensic_quality`,
`forensic_dilution`, `forensic_redline`, `forensic_segments`,
`forensic_incentives`). `initialize` and `tools/list` are free.

## Install

### As an agent skill

Copy this repository into your agent's skills directory. For example, for
Claude Code:

```bash
git clone https://github.com/launchforce/forensic-equity-audit.git \
  ~/.claude/skills/forensic-equity-audit
```

The agent loads `SKILL.md` and knows when to call the paid endpoints. It still
needs a wallet with a little USDC on Base to pay for artifacts.

### As a reference client

```bash
git clone https://github.com/launchforce/forensic-equity-audit.git
cd forensic-equity-audit/scripts
npm install
export EVM_PRIVATE_KEY=0x...            # Base wallet with a few USDC
node pay-fetch.mjs \
  --url https://filings.launchforce.com/v1/forensics/quality/AAPL \
  --out quality-AAPL.json --max-usdc 0.05
```

`--max-usdc` is a hard ceiling: the client refuses to sign an authorization above
it. The private key never leaves the process.

The full five-call audit is in `SKILL.md`; start with the $0.05 quality screen.

## Worked example

[MSFT FY2026 10-K](examples/MSFT-2026-10K.md) — a full five-artifact audit with
the raw signed JSON checked in under `examples/artifacts/MSFT/`, so you can run
the verifier on it without buying anything. Every number in the report comes from
one of those files.

## Verify what you bought

A `200` only proves the server answered. The digest and signature prove the bytes
are the ones the operator signed:

```bash
node scripts/verify.mjs quality-AAPL.json \
  --pubkey "$(curl -s https://filings.launchforce.com/v1/keys \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key"])')"
```

The verifier recomputes the canonical SHA-256, checks it against
`integrity.content_sha256`, and verifies the Ed25519 signature against the
published key. It runs offline in about a millisecond.

## Free probes

```bash
curl -sS https://filings.launchforce.com/healthz
curl -sS https://filings.launchforce.com/v1/index     # covered tickers + accessions
curl -sS https://filings.launchforce.com/v1/keys      # signing key
curl -sS https://filings.launchforce.com/.well-known/x402
curl -sS https://filings.launchforce.com/llms.txt     # machine-readable catalog
```

An unpaid probe of a covered ticker returns `402` with the payment challenge. An
uncovered ticker returns `402` with `accepts: []` — **do not pay that**; the
client will not sign it.

## Requirements

- Node.js 18+ (the reference client uses `viem`; installed by `npm install`).
- A Base wallet holding USDC (mainnet, `eip155:8453`). The facilitator submits the
  transfer, so the payer needs **no ETH for gas**.
- Nothing else. No signup, no API key.

## Notes and limits

- Point-in-time extracts of public filings with recorded verification — **not
  investment advice**, not a valuation, not audited conclusions.
- US SEC registrants with XBRL only (no 20-F foreign private issuers, funds, or
  SPAC shells). Check `/v1/index` first.
- Paid calls are final; there is no refund path in x402. Probe coverage for free
  before paying.
- If a client sends a payment for an uncovered ticker, the server refuses before
  settlement and no USDC moves.

## License

MIT — see [LICENSE](LICENSE). The skill text and client scripts are free to fork,
embed, and redistribute.
