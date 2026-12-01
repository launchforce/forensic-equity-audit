/**
 * Artifact provenance verification (canonical digest + Ed25519 signature).
 *
 * Shared by pay-fetch.mjs and testable on its own:
 *   node verify.mjs <artifact.json> [--pubkey <base64 raw key>]
 * Exits 1 on any mismatch.
 */
import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { readFileSync } from "node:fs";

/**
 * Canonical JSON per the artifact contract: sorted keys at every depth, no
 * insignificant whitespace. content_sha256 is defined over this form with the
 * integrity block removed.
 */
function canonicalize(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`).join(",")}}`;
}

/**
 * Verify an artifact we just paid for, BEFORE trusting it. A 200 only proves the
 * server said yes: the digest and the Ed25519 signature are what prove the bytes
 * are the ones the operator signed. Runs offline; ~1ms for a 4KB payload.
 */
export function verifyArtifactBody(bodyText, expectedSha, publicKeyB64) {
  let artifact;
  try {
    artifact = JSON.parse(bodyText);
  } catch {
    return { ok: false, reason: "response is not JSON (refusing to treat it as an artifact)" };
  }
  const declared = artifact?.integrity?.content_sha256;
  if (!declared || !/^[0-9a-f]{64}$/.test(declared)) {
    return { ok: false, reason: "artifact has no integrity.content_sha256" };
  }
  if (expectedSha && expectedSha !== declared) {
    return { ok: false, reason: `X-Artifact-Sha256 (${expectedSha.slice(0, 12)}…) != declared digest (${declared.slice(0, 12)}…)` };
  }
  const { integrity, ...payload } = artifact;
  const computed = createHash("sha256").update(Buffer.from(canonicalize(payload), "utf8")).digest("hex");
  if (computed !== declared) {
    return { ok: false, reason: `canonical digest mismatch: body hashes to ${computed.slice(0, 12)}…, artifact claims ${declared.slice(0, 12)}…` };
  }
  let signatureOk = null;
  if (publicKeyB64) {
    try {
      const raw = Buffer.from(publicKeyB64, "base64");
      if (raw.length !== 32) return { ok: false, reason: `published public key is ${raw.length} bytes, expected 32` };
      const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw]);
      const key = createPublicKey({ key: spki, format: "der", type: "spki" });
      const sig = Buffer.from(artifact.integrity.signature.sig, "base64");
      signatureOk = cryptoVerify(null, Buffer.from(declared, "utf8"), key, sig);
      if (!signatureOk) return { ok: false, reason: "Ed25519 signature does not verify against /v1/keys" };
    } catch (err) {
      return { ok: false, reason: `signature check failed: ${err.message}` };
    }
  }
  return { ok: true, artifact, signatureOk, declared };
}


// --- CLI -------------------------------------------------------------------
if (process.argv[1] && process.argv[1].endsWith("verify.mjs")) {
  const file = process.argv[2];
  const keyIdx = process.argv.indexOf("--pubkey");
  const pub = keyIdx >= 0 ? process.argv[keyIdx + 1] : process.env.ARTIFACT_PUBLIC_KEY || null;
  if (!file) {
    process.stderr.write("usage: node verify.mjs <artifact.json> [--pubkey <base64>]\n");
    process.exit(2);
  }
  const result = verifyArtifactBody(readFileSync(file, "utf8"), null, pub);
  if (!result.ok) {
    process.stderr.write(`FAIL ${file}: ${result.reason}\n`);
    process.exit(1);
  }
  process.stdout.write(
    `PASS ${file}: sha256=${result.declared.slice(0, 12)}… signature=${result.signatureOk === true ? "verified" : "not checked (no key)"}\n`,
  );
}
