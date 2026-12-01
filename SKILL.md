---
name: forensic-equity-audit
description: 'Forensic audit of a public company from its SEC filings: quality of earnings, dilution, disclosure drift, executive incentive alignment and segment integrity, scored into one ranked red-flag report. Trigger on: "forensic audit", "quality of earnings", "is this company hiding something", "dilution analysis", "risk factor changes", "executive incentive alignment", "segment reporting change", "SEC filing analysis", "M-Score", "accruals", "pre-investment due diligence on a public company". Pays ~$0.65 in USDC on Base for five signed artifacts through x402.'
---

# Forensic equity audit (SEC filings → ranked red flags)

Turn a ticker into an evidence-backed forensic screen of a public company, using
five signed SEC-derived artifacts. Every number cites the field, the artifact and
the filing it came from. Cost for a full deep dive is **$0.65 in USDC on Base**
(pay-per-endpoint, no account, no API key).

The paid surface is this API:

| Endpoint | Price | What it answers |
| --- | --- | --- |
| `GET /v1/forensics/dilution/{TICKER}` | $0.10 | Are shares growing? What is stock comp really costing? Are buybacks offsetting grants? |
| `GET /v1/forensics/redline/{TICKER}` | $0.15 | What changed in Risk Factors / MD&A between two filings - deleted disclosures, softened guidance, accounting-policy shifts? |
| `GET /v1/forensics/incentives/{TICKER}` | $0.20 | What are executives paid for, and what is excluded from their bonus metrics? |
| `GET /v1/forensics/segments/{TICKER}` | $0.15 | Did the segment definitions change, and what does that hide? |
| `GET /v1/forensics/quality/{TICKER}` | $0.05 | Beneish M-Score, accruals, working-capital divergence, tax-rate anomaly, debt maturity. |

Free: `GET /v1/index` (coverage catalog), `GET /v1/keys` (signature keys),
`GET /healthz`, `GET /.well-known/x402`. MCP: `POST /mcp` with tools
`forensic_dilution`, `forensic_redline`, `forensic_incentives`,
`forensic_segments`, `forensic_quality`.

## When to use

- Pre-investment due diligence on a public company, especially small/mid caps
  where accrual and disclosure signals move first.
- "Quality of earnings" / "is this company hiding something" questions after an
  earnings miss, a guidance cut, a CFO departure, or a restatement.
- Dilution and stock-compensation analysis for a company that pays heavily in
  shares.
- Tracking risk-factor and MD&A changes between consecutive 10-K/10-Q filings.
- Checking whether executive incentives reward the metric the company is
  touting (for example: is stock comp excluded from the bonus plan?).
- Segment reporting changes that reduce transparency (removed members).

## When NOT to use

- You need a valuation, price target, or buy/sell recommendation. This is a
  forensic screen, not investment advice.
- The company is not a US SEC registrant with XBRL filings (foreign private
  issuers on 20-F, funds, SPAC shells, private companies). Check `/v1/index`.
- You need intraday or price data, options flow, or news. Use a market-data source.
- You need the full text of a filing. This gives structured extracts and quotes;
  read the primary document on sec.gov for legal review.
- You cannot spend $0.05-$0.65 in USDC on Base. There is no free tier.

## 1. Preflight: coverage is free, use it

Never pay for a ticker that is not covered. `GET /v1/index` is free and returns
`{schema_version, generated_at, artifacts:[...]}`, where each entry has
`artifact_id`, `ticker`, `cik`, `company_name`, `endpoint`, `accession`, `form`,
`filed_at`, `period_of_report`, `generated_at`, `content_sha256`, `key_id`, `path`
and `bytes`. That is also how you learn which accession each endpoint is
currently serving. If the body carries `complete: false` / `artifacts_omitted:
true`, it is a capped fresh-deploy sample, not the full corpus: do not treat a
missing ticker as definitive until `v1/manifest.json` exists. (Older builds
called this array `assets`; if you see that key, the deployment is stale.)

```bash
API="${FORENSIC_API:-https://filings.launchforce.com}"
curl -sS "$API/v1/index" | python3 -m json.tool | head -60
curl -sS "$API/healthz"      # expect 200
curl -sS "$API/v1/keys"      # key_id + Ed25519 public_key, for step 6
```

Pick the ticker format the catalog uses (uppercase; `.` and `-` are allowed, so
`BRK.B` is fine). If the ticker is absent, stop. The unpaid probe for an
uncovered ticker still returns HTTP 402 (the discovery invariant) but with
`error: "ticker_not_covered"`, `accepts: []` and
`extensions.coverage.available_tickers_url`; a compliant x402 client signs
nothing. If a client ignores that and sends a payment signature, the Worker
refuses with `422 {"error":{"code":"ticker_not_covered"}}` **before** verify or
settle, so no USDC moves.

## 2. Pay and fetch: HTTP surface

x402 is a 402-then-pay dance. The reference client below does all three steps
and saves the artifact. It refuses to overspend (`--max-usdc`).

```bash
API="${FORENSIC_API:-https://filings.launchforce.com}"
cd scripts && npm install   # once; installs viem
export EVM_PRIVATE_KEY=0x...                             # Base wallet with a few USDC

node scripts/pay-fetch.mjs \
  --url "$API/v1/forensics/quality/AAPL" \
  --out quality-AAPL.json --max-usdc 0.05
```

The dance it performs, verbatim, so you can reproduce or debug it:

1. `GET` without payment → **402** with header
   `PAYMENT-REQUIRED: base64(JSON)`. Decode it:

   ```bash
   curl -sS -D /tmp/h -o /tmp/b "$API/v1/forensics/quality/AAPL"
   grep -i '^payment-required:' /tmp/h | cut -d' ' -f2- | tr -d '\r' \
     | base64 --decode | python3 -m json.tool
   ```

   You get `{"x402Version":2,"accepts":[{...}]}`. The offer you want has
   `scheme:"exact"`, `network:"eip155:8453"` (Base mainnet),
   `asset:"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"` (USDC, 6 decimals) and
   `maxAmountRequired` in USDC units (`50000` = $0.05). Other `accepts` entries
   exist only if the operator configured them - take the Base/USDC one.

2. Build an EIP-3009 `TransferWithAuthorization` for exactly
   `maxAmountRequired`, to `payTo`, over the USDC EIP-712 domain
   `{name:"USD Coin",version:"2",chainId:8453,verifyingContract:<usdc>}`, with a
   random 32-byte `nonce` and `validBefore` a few minutes ahead. Sign it with
   the wallet. The signature is an ordinary `personal_sign`-style EIP-712
   signature; the facilitator verifies and settles it. No approval transaction
   and no gas is needed from you - the facilitator submits the transfer.

3. Retry the same `GET` with
   `PAYMENT-SIGNATURE: base64({"x402Version":2,"scheme":"exact","network":"eip155:8453","payload":{"signature":"0x...","authorization":{...}}})`.
   Older deployments accept the same payload under `X-PAYMENT`; `pay-fetch.mjs`
   tries that automatically.

On success: `200`, the artifact JSON body, `X-Artifact-Sha256` (the hash you will
verify in step 6), `PAYMENT-RESPONSE: base64({"success":true,"transaction":"0x...",
"network":"base", ...})` and `Cache-Control: public, max-age=60`. Decode the
receipt and keep the transaction hash as your payment proof.

Cheaper probes, same API:

```bash
# $0.05 screen first: earnings quality only
node scripts/pay-fetch.mjs \
  --url "$API/v1/forensics/quality/AAPL" --out quality-AAPL.json
# $0.10 dilution only
node scripts/pay-fetch.mjs \
  --url "$API/v1/forensics/dilution/AAPL" --out dilution-AAPL.json
# full $0.65 deep dive: all five, then the rubric in step 4
```

Run the five calls sequentially. Do not batch a full deep dive before the cheap
screen looks interesting - the screen is 8% of the cost.

## 3. Pay and fetch: MCP surface

`POST /mcp` is an MCP server (Streamable HTTP) with a paid tool surface. Tool
names map 1:1 to the endpoints above and each takes `{"ticker":"AAPL"}`.

- `initialize` and `tools/list` are **free**: they return no artifact, so you can
  discover the tools and their schemas without paying (this is also what lets
  directory crawlers index the server).
- `tools/call` is **paid**, priced at that tool's endpoint price. Every tool call
  needs its own payment authorization: a fresh `PAYMENT-SIGNATURE` per request.
- JSON-RPC **batches are rejected** (`400 batched_json_rpc_unsupported`) because
  one payment must buy exactly one tool call. Send one message per request.

```bash
API="${FORENSIC_API:-https://filings.launchforce.com}"

# 1. FREE: discover the server and the tool catalog (no payment)
curl -sS -X POST "$API/mcp" \
  -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"forensic-skill","version":"1.0"}}}'

curl -sS -X POST "$API/mcp" \
  -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'

# 2. PAID: one tool call, one fresh payment authorization
#    PAYMENT-SIGNATURE: <base64 payment payload for that tool's price>
curl -sS -X POST "$API/mcp" \
  -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -H "PAYMENT-SIGNATURE: $PAYLOAD" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"forensic_dilution","arguments":{"ticker":"AAPL"}}}'
```

Pricing: `tools/call` costs that tool's endpoint price ($0.05-$0.20), and a deep
dive over MCP costs the same $0.65 as REST. Use MCP when your client already
speaks x402; use REST when it does not.

Most MCP clients (Claude Desktop/Code, Cursor, etc.) cannot mint a fresh x402
authorization per tool call. If yours cannot, use the HTTP surface from step 2 -
it is the same data for the same price. A client that *can* attach headers gets a
config like `{"mcpServers":{"forensic-sec":{"type":"http","url":".../mcp"}}}`
and its transport layer supplies the per-call `PAYMENT-SIGNATURE`.

## 4. Synthesis rubric (rank the red flags)

Every artifact has the same envelope: `as_of_filing.{accession,form,filed_at,
period_of_report}`, `provenance.verification.{status,figures_extracted,
figures_verified,figures_flagged,checks}`, `integrity.{content_sha256,signature,
signed_at}`. Read those first: a `provenance.verification.status` of `flagged`
means at least one extracted figure failed its raw-text re-check and was nulled -
treat that field as missing, not as zero.

Score five dimensions, then combine. Use only non-null fields; if a dimension has
no usable input, drop it and renormalise the remaining weights (report the
coverage you actually had).

| Dimension (weight) | Payload fields | 0 = clean | 50 = watch | 100 = severe |
| --- | --- | --- | --- | --- |
| **Earnings quality** (25%) | `quality.data.beneish.score`, `quality.data.accruals.ratio_pct`, `quality.data.accruals.band`, `quality.data.working_capital.divergence_flag`, `quality.data.tax.anomaly` | M-Score ≤ -2.22 and accruals band `clean` and no divergence | M-Score in (-2.22, -1.78] (grey zone), or accruals band `watch` (5-10%) | M-Score > -1.78 (likely manipulator), or accruals band `elevated` (>10%), or `divergence_flag:true`, or `tax.anomaly:true` |
| **Dilution & stock comp** (20%) | `dilution.data.dilution_score.score` / `.band`, `dilution.data.burn.three_year_cagr_pct`, `dilution.data.stock_comp.sbc_pct_of_revenue`, `dilution.data.buybacks.buyback_efficiency_pct`, `dilution.data.fcf_minus_sbc.fcf_minus_sbc_margin_pct` | `dilution_score.band:"low"` (score <25) | `moderate` (25-59) or 3-yr share CAGR >2% | `high`/`severe` (score ≥60), or `sbc_pct_of_revenue` >10%, or `buyback_efficiency_pct` <50% |
| **Disclosure drift** (20%) | `redline.data.summary.{deleted,softened_guidance,accounting_policy_shift}`, `redline.data.changes[].{label,confidence,section}` | 0 deleted, 0 accounting-policy shift, ≤1 softened | one `deleted_disclosure` or one `accounting_policy_shift` at `confidence` ≥0.7 | ≥2 `deleted_disclosure`, or any `accounting_policy_shift`, or `softened_guidance` ≥3, or a deleted risk factor section |
| **Incentive alignment** (20%) | `incentives.data.incentive_metrics[].{metric,weight_pct,horizon}`, `incentives.data.sbc_treatment.excluded_from_bonus_metrics`, `incentives.data.governance.{anti_hedging_policy,clawback_policy,insider_pledging_allowed}`, `incentives.data.pay_vs_performance.{tsr_return_pct_1y,peer_tsr_pct_1y,ceo_pay}` | SBC excluded from bonus metrics, anti-hedging + clawback in place, long-term metrics dominate, TSR ≥ peer | SBC treatment null/unverified, or clawback only, or short-term metrics ≥50% of weight | SBC *included* in bonus metrics, or no anti-hedging *and* no clawback, or 100% short-term weight, or TSR below peer while CEO pay rose |
| **Segment integrity** (15%) | `segments.data.redefinitions[].change`, `segments.data.segments[].yoy_pct`, `segments.data.backlog.{method,coverage_ratio}` | no redefinitions, `backlog.method` disclosed, segment growth broad | `added_member` or `renamed_member` | any `removed_member` (concealment signal), or a segment collapsed to a catch-all while total revenue grew |

Composite = Σ(weight × dimension score) / Σ(weights used). Bands:

| Composite | Band | Meaning |
| --- | --- | --- |
| 0-24 | **LOW** | No forensic red flags in the covered fields. Keep the report short. |
| 25-44 | **WATCH** | One or two soft signals. List them, do not dramatise. |
| 45-64 | **ELEVATED** | Coordinated signals (for example: elevated accruals + softened guidance + short-term incentives). Read the actual filing sections before drawing conclusions. |
| 65-84 | **HIGH** | Multiple independent hard signals. This is what forensic diligence exists to surface. |
| 85-100 | **SEVERE** | Manipulation-consistent combination (M-Score > -1.78 with elevated accruals and a deleted disclosure). Verify manually against the primary documents. |

Red-flag ledger - every flag you report must carry these five things:

```
[severity 1-5] <one-line claim>
  evidence: <artifact_id> → <field path> = <value>
  context:  <as_of_filing.form> <as_of_filing.accession> filed <filed_at>
  why:      <the mechanism, one sentence>
  check:    <what to read in the 10-K/DEF 14A to confirm or kill it>
```

Severity guide: 5 = fraud-consistent (Beneish > -1.78 *and* accruals elevated);
4 = concealment (removed segment member, deleted risk factor, accounting-policy
shift); 3 = incentive misalignment or dilution that material changes per-share
economics; 2 = watch items (grey-zone M-Score, one softened target, SBC >5% of
revenue); 1 = noise (date-only redline edits, boilerplate). Sort the ledger by
severity, then by how many dimensions agree.

Guardrails when scoring: `null` means *not disclosed or not verifiable* - never
score it as zero, and say so. `date_only` and `boilerplate_edit` redline labels
are noise. A single grey-zone M-Score is not evidence of fraud (the model has a
meaningful false-positive rate on fast-growing companies).

## 5. Required output template

Produce exactly this Markdown report. Keep every number attributable to a field.

```markdown
# Forensic audit: {company_name} ({ticker}) - {band} ({composite}/100)

As of {as_of_filing.form} {as_of_filing.accession}, period {period_of_report},
filed {filed_at}. Artifacts generated {generated_at}. Coverage: {n}/5 endpoints,
{coverage_note}.

## Verdict

{band} at {composite}/100. {one sentence on the dominant signal.}
Top flags:
1. [severity {s}] {claim} - {dimension}
2. [severity {s}] {claim} - {dimension}
3. [severity {s}] {claim} - {dimension}

## Dilution

{diluted_current} diluted shares vs {diluted_prior_year} ({change_pct}%).
3-yr burn CAGR {three_year_cagr_pct}% ({verdict}). SBC {sbc_expense_current} USD =
{sbc_pct_of_revenue}% of revenue, {unrecognized_comp_cost} USD unrecognized over
{weighted_avg_vesting_years} yr. Buybacks {spend_current} USD, efficiency
{buyback_efficiency_pct}%, grants offset {grant_offset_pct}%. FCF-SBC margin
{fcf_minus_sbc_margin_pct}%. Score {score}/100 ({band}): {drivers}.
Rollforward balances: {balances}. {interpretation}

## Disclosure Drift

{form} vs {prior_accession} ({days_between} days): added {added}, deleted
{deleted}, modified {modified}, softened guidance {softened_guidance},
accounting-policy shifts {accounting_policy_shift}. {for each change with
confidence >= 0.7: label, section, prior/current quote, rationale.}

## Incentive Alignment

Proxy {proxy.form} filed {proxy.filed_at}, meeting {proxy.meeting_date}.
CEO pay {ceo_pay} vs net income {net_income}; 1-yr TSR {tsr_return_pct_1y}% vs
peer {peer_tsr_pct_1y}%. Metrics: {metric, weight_pct, horizon}. SBC excluded
from bonus metrics: {excluded_from_bonus_metrics} (evidence: {evidence_quote}).
Governance: anti-hedging {anti_hedging_policy}, clawback {clawback_policy},
pledging allowed {insider_pledging_allowed}. 10b5-1: {n} disclosed.

## Segment Integrity

Period {period.current} vs {period.prior}. Segments: {name, revenue, yoy_pct}.
Redefinitions: {change, member, note}. Axes used: {axis, member_count}. Backlog
method {backlog.method}, RPO {rpo}, coverage {coverage_ratio}. {interpretation}

## Earnings Quality

M-Score {score} ({verdict}), FY {fiscal_year}. Components: DSRI {DSRI}, GMI {GMI},
AQI {AQI}, SGI {SGI}, DEPI {DEPI}, SGAI {SGAI}, LVGI {LVGI}, TATA {TATA}.
Accruals {ratio_pct}% of avg assets ({band}). DSO {dso} ({dso_change_pct}%),
DIO {dio} ({dio_change_pct}%), revenue growth {revenue_growth_pct}%,
divergence {divergence_flag}. ETR anomaly {anomaly}. Debt {total_debt}
({method}), {buckets}.

## Source Provenance & Signature Check

| artifact | content_sha256 | key_id | figure checks | verified |
| {endpoint} | {sha[:16]}... | {key_id} | {figures_verified}/{figures_extracted} | {status} |

Verification: hash recomputed and Ed25519 signature verified against
GET /v1/keys on {date}. {PASS/FAIL per artifact.}
Payment: {n} calls, {usdc} USDC, receipts {tx hashes}.
Limits: point-in-time extract of public filings; restatements re-ingest under a
new accession; not investment advice.
```

## 6. Verify provenance before trusting a number

The API signs every artifact. `content_sha256` is
`sha256(canonical_json(artifact without "integrity"))`, where canonical JSON is
UTF-8, keys sorted at every depth, no whitespace. `signature.sig` is
`base64(ed25519_sign(private_key, utf8(content_sha256)))`, and the public key is
served at `GET /v1/keys`.

One command, when you have this repo checked out:

```bash
node scripts/verify.mjs quality-AAPL.json \
  --pubkey "$(curl -s "$API/v1/keys" | python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key"])')"
#  PASS content hash ... PASS signature: Ed25519 valid over content_sha256
#  verify-artifact: OK - artifact is authentic and unmodified
```

Standalone (python3 + openssl ≥ 3.0), if you only have the JSON:

```bash
ART=quality-AAPL.json
API="${FORENSIC_API:-https://filings.launchforce.com}"
python3 - "$ART" <<'PY' > /tmp/content_sha
import hashlib, json, sys
buf = open(sys.argv[1], "rb").read()
start = buf.find(b'"integrity":')            # canonical JSON: cut this member out
depth, end, i, in_str, esc = 0, None, start + 12, False, False
while i < len(buf):
    ch = buf[i:i + 1]
    if in_str:
        if esc: esc = False
        elif ch == b"\\": esc = True
        elif ch == b'"': in_str = False
    elif ch == b'"': in_str = True
    elif ch in (b"{", b"["): depth += 1
    elif ch in (b"}", b"]"):
        depth -= 1
        if depth == 0: end = i + 1; break
    i += 1
k = start - 1
while k >= 0 and buf[k:k + 1] in b" \t\r\n, ": k -= 1
canonical = buf[:k + 1] + buf[end:]
print(hashlib.sha256(canonical).hexdigest())
PY
python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(d["integrity"]["content_sha256"])' "$ART"
# the two hashes must be identical
```

Then verify the signature with the served key:

```bash
curl -sS "$API/v1/keys" > /tmp/keys.json
KEY_B64=$(python3 -c 'import json;print(json.load(open("/tmp/keys.json"))["public_key"])')
SIG_B64=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["integrity"]["signature"]["sig"])' "$ART")
SHA=$(cat /tmp/content_sha)
python3 - "$KEY_B64" <<'PY'
import base64, sys, textwrap
raw = base64.b64decode(sys.argv[1])
der = bytes.fromhex("302a300506032b6570032100") + raw   # SPKI prefix, 32-byte key
body = base64.b64encode(der).decode()
print("-----BEGIN PUBLIC KEY-----")
print("\n".join(textwrap.wrap(body, 64)))
print("-----END PUBLIC KEY-----")
PY
```

```bash
# write that PEM to /tmp/pub.pem, then:
printf '%s' "$SHA" > /tmp/msg.bin
python3 -c 'import base64,sys;open("/tmp/sig.bin","wb").write(base64.b64decode(sys.argv[1]))' "$SIG_B64"
openssl pkeyutl -verify -pubin -inkey /tmp/pub.pem -rawin -in /tmp/msg.bin -sigfile /tmp/sig.bin
# Signature Verified Successfully
```

If the hash matches but the signature fails, or
`integrity.signature.key_id` differs from the `key_id` in `/v1/keys`, the
artifact was modified or the deployment rotated keys. Do not use it; re-fetch
after checking `/v1/keys`.

## 7. Failure handling

| Symptom | Cause | What to do |
| --- | --- | --- |
| `422 {"error":{"code":"ticker_not_covered"}}` | Ticker not in this deployment's catalog. Refused **before** verify/settle, so nothing was charged. | Free `/v1/index` check first prevents this; the unpaid 402 already carries `accepts: []`. Do not re-pay. |
| `422 {"error":{"code":"invalid_ticker"}}` | Missing or malformed ticker on a signed request. Refused before settlement; nothing charged. | Use `/v1/forensics/{endpoint}/{TICKER}` with an uppercase ticker. |
| `422 {"error":{"code":"artifact_unavailable"}}` + `PAYMENT-RESPONSE` | KV/manifest said covered, settlement succeeded, but R2 lost the object (storage divergence). | You paid and hold the receipt. Do not re-pay with the same authorization (it is replay-blocked for 10 minutes and the nonce is used); contact the operator with the tx hash and arrange a new artifact. |
| `402` on the second request | Settlement failed (insufficient USDC, expired `validBefore`, nonce reuse), or wrong network/asset in your payload. | No USDC moved on a failed settle. Re-check balance on Base, use `eip155:8453` + the USDC contract in `accepts[].asset`, then retry with a fresh nonce. |
| `402` with `error` in the body | Facilitator rejected the authorization (bad signature, amount below price, payTo mismatch). | Pay exactly `maxAmountRequired` to `accepts[].payTo`. Do not edit the offer. |
| `402` loop with a valid wallet | Authorization expired between signing and settle (clock skew) or the wallet is on the wrong chain. | Sign with `validBefore` = now + 5-10 min; keep the wallet on Base. |
| `402 {"error":{"code":"replay_detected"}}` + `Retry-After` | This exact `(from, nonce)` already settled inside the Worker's 10-minute replay cache. | Do not retry the same authorization. Use a fresh nonce for a new request; on-chain nonce state is final. |
| `429 {"error":{"code":"rate_limited"}}` + `Retry-After` | Too many paid attempts from this client IP in the last minute. No verify/settle happened. | Wait `Retry-After` and retry with a fresh authorization. Unpaid `/v1/index` probes are not rate-limited. |
| `404`/`400` on a route | Wrong path shape. | It is `/v1/forensics/{endpoint}/{TICKER}`, no trailing slash, uppercase ticker. |
| stale artifact | Ingest lag: `generated_at` older than the latest filing. | Compare `as_of_filing.accession` with the latest accession for the ticker; if behind, treat as point-in-time and report the staleness. |
| verification FAIL | Bytes modified, or key rotation in flight. | Re-fetch; compare `key_id` with `/v1/keys`; discard unverifiable artifacts. |

**No-refund policy.** Settlement is atomic: either the facilitator settles the
exact authorization and you get the artifact, or nothing is transferred. A
successful settlement is final and non-refundable - the artifact is deterministic
work over public filings performed at request time. There is no subscription, no
account, and no mechanism to reverse a settled payment. Check coverage and price
before you sign.

## 8. Ethics and limitations

- **Forensic screening, not investment advice.** Nothing here is a
  recommendation, a valuation, or a conclusion of wrongdoing. Red flags are
  hypotheses that require reading the primary documents.
- **Point-in-time.** Artifacts are immutable snapshots keyed by accession. When a
  company restates, a new accession produces a new artifact and `latest.json`
  moves; old artifacts stay valid for the filing they describe. Always report
  `as_of_filing` with every number.
- **Deterministic, verifiable extraction.** Figures come from XBRL and filing
  HTML with a re-check against raw text; anything that fails is `null` and the
  check records why. `null` is not zero.
- **Beneish M-Score and accrual screens have known false positives** (fast
  growth, acquisitions, one-off charges). Present them as screens with the
  component table, never as verdicts.
- **No non-public information** is used or implied. Everything derives from SEC
  EDGAR filings. Do not add material non-public information to a report built
  from these artifacts.
- **Respect SEC fair access** if you run your own ingest plane: compliant
  `User-Agent`, ≤10 requests/second.
- **Parties may be adversarial about being characterised.** Attribute every
  claim to a field and filing, avoid accusatory language, and state the
  limitations in the report.
