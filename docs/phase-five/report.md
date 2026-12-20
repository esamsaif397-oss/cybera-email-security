# Phase 5 – External Integration and Deployment Diagnostics

## Scope and delivery constraints

- Independent branch: `vibe/phase-five-external-dcbc5a`.
- Base: head of PR #5 (`65553d4009cd94b4b6b0ecdf8602fcc8ee4155cf`).
- PR #5 was not modified. No pull request was merged and the application was not deployed publicly.
- No Cloudflare setting was changed. No API key or other secret was printed, committed, or requested in chat.

## Executive summary

### Resolved locally

- Built and ran a safe loopback integration harness for HTTPS and SMTP STARTTLS.
- Added 80 diverse synthetic messages to the evaluation set while preserving 200 total samples and balanced labels/languages.
- Fixed six false-negative scam patterns involving gift-card codes, Bitcoin transfers, and prize fees, with regression tests.
- Collected sanitized Cloudflare and Mistral diagnostics and documented the remaining external blockers.

### Still open

- Cloudflare Workers Builds fails externally, but the detailed build log is unavailable without authorized dashboard access.
- Mistral rejects the configured credential with HTTP 401 `Invalid API Key`; real inference is not verified.
- Production HTTPS, a real SMTP provider, public deployment, and real-user evaluation data were not tested.

## 1. Cloudflare Workers Builds diagnostics

The PR #5 head was inspected read-only:

- Check run: `155729685635` — `Workers Builds: cybera-email-security` — `failure`.
- Build ID: `b5586a33-c307-4afc-8066-4308ae000088`.
- GitHub check metadata contains zero annotations and no compiler/build error text.
- The Cloudflare dashboard build URL returned HTTP 403 to this sandbox.
- No Cloudflare connector is available in this session, and the repository has no local Wrangler/Worker build configuration to diagnose.

**Conclusion:** the external build failure is confirmed, but its root cause is not available from accessible evidence. An authorized Cloudflare user must inspect the dashboard build log. No setting, integration, workflow, or deployment was changed.

Evidence: [cloudflare-results.json](cloudflare-results.json).

## 2. Mistral HTTP 401 diagnosis

A real request to `GET https://api.mistral.ai/v1/models` was made using the environment-provided credential and a synthetic request only.

- HTTP status: **401**.
- Sanitized API response: `{"detail":"Invalid API Key"}`.
- Diagnosis: Mistral rejected the configured credential as invalid.
- The key, authorization header, and raw secret material were not printed or committed.
- Real Mistral inference remains **not verified**. The existing local-heuristic fallback remains available, but it is not a successful Mistral integration.

Next action: rotate or provide a valid key through a secure environment. Do not paste API keys in chat.

Evidence: [mistral-results.json](mistral-results.json).

## 3. Safe HTTPS and SMTP integration tests

Command: `.venv/bin/python -m scripts.integration_smoke`.

The harness uses only `127.0.0.1`, an ephemeral self-signed certificate, a temporary SQLite database, and a synthetic local SMTP server. Private keys and certificates are generated in a temporary directory and are not committed.

| Test | Actual result |
| --- | --- |
| HTTPS `/health` | HTTP 200 with `{"status":"ok"}` |
| HTTPS TLS | **TLSv1.3**, certificate verified against the ephemeral test certificate |
| SMTP submission | Application accepted the message; synthetic server received **1 message** |
| SMTP STARTTLS | **Passed**, one STARTTLS command, **TLSv1.3** |
| External production HTTPS/SMTP | **Not tested** |

These are local integration tests, not proof of a public TLS endpoint, a real SMTP provider, SMTP authentication, or production deliverability.

Evidence: [integration-results.json](integration-results.json).

## 4. Diverse and safe email evaluation

The new `data/evaluation_emails_diverse.json` contains:

- **200 unique synthetic messages**.
- **80 newly diversified samples** in addition to the Phase 3 templates.
- 50 samples per label: `safe`, `phishing`, `scam`, `spoof`.
- 100 Arabic and 100 English samples.
- Reserved example domains or official brand domains only in synthetic safe examples; no real user data.

### Before the transactional-pattern fix

- Exact-label accuracy: **95.00%**.
- Macro F1: **95.95%**.
- Binary accuracy: **97.00%**.
- Binary false negatives: **6**.

The false negatives involved gift-card codes, Bitcoin wallet transfers, and prize-collection fees in Arabic and English.

### After the fix

- Exact-label accuracy: **98.00%**.
- Macro F1: **98.96%**.
- Binary accuracy / precision / recall / F1: **100% / 100% / 100% / 100%**.
- Binary false positives / false negatives: **0 / 0**.
- Arabic and English exact-label accuracy: **98.00% each**.
- Remaining exact-label differences: **4** phishing samples with dangerous attachments classified as `high_risk` rather than `phishing`; all remain non-safe alerts.

| True category | Accuracy | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: |
| safe | 100.00% | 100.00% | 100.00% | 100.00% |
| phishing | 98.00% | 100.00% | 92.00% | 95.83% |
| scam | 100.00% | 100.00% | 100.00% | 100.00% |
| spoof | 100.00% | 100.00% | 100.00% | 100.00% |

The original Phase 3 set also remains at **99.00% exact-label accuracy**, **99.49% macro F1**, and **100% binary metrics** after the change. These results apply only to synthetic datasets and are not a guarantee of real-world accuracy.

Evidence: [diverse evaluation report](evaluation/evaluation-report.md) and [diverse evaluation JSON](evaluation/evaluation-results.json).

## 5. Verification performed

- `.venv/bin/pytest -q` — **39 passed**.
- `.venv/bin/bandit -r app scripts -q` — **no issues**.
- `pip-audit` for `requirements.txt` and `requirements-dev.txt` — **no known vulnerabilities**.
- `pip check` — **no broken requirements**.
- Python compilation and `git diff --check` — **passed**.
- Local HTTPS and SMTP STARTTLS harness — **passed** as detailed above.
- Original and diverse evaluator runs — **completed** with the metrics above.

## 6. PR #6 final CI monitoring

- Monitored head: `c2d2e167800548404c428aea9d988a300b1af20c`.
- GitHub Actions run `50471134243` / job `155732274068` — **success**, with **39 passed in 6.01s**.
- Bandit — **no issues**; pip-audit for both requirements files — **no known vulnerabilities**; pip check — **no broken requirements found**.
- Cloudflare Workers Builds check run `155732300094` — **failure** after 29 seconds; build ID `fdaa3b61-3b7a-4481-999d-5091f2d255ab`.
- Cloudflare returned **zero annotations and no available build logs**; the dashboard returned **HTTP 403**, so the root cause remains unverified.
- Mistral remains **HTTP 401 `Invalid API Key`**; real inference is not verified and no key was disclosed.
- This was a documentation-only update. No application code, Cloudflare setting, or PR #5 was changed; no PR was merged and no application was deployed.

## 7. Resolved versus open issues

| Area | Status |
| --- | --- |
| Local HTTPS integration harness | Resolved and tested on loopback |
| Local SMTP STARTTLS harness | Resolved and tested on loopback |
| Diverse synthetic evaluation coverage | Expanded and regression-tested |
| Six transactional scam false negatives | Fixed and regression-tested |
| Cloudflare root cause | **Open — authorized dashboard logs required** |
| Mistral real connection | **Open — configured key rejected with 401** |
| Production HTTPS/SMTP/deployment | **Open — not tested or approved** |
| Real-world accuracy validation | **Open — requires a larger independent labeled dataset** |

## Evidence index

- [Cloudflare results](cloudflare-results.json)
- [Mistral results](mistral-results.json)
- [HTTPS/SMTP integration results](integration-results.json)
- [Diverse evaluation report](evaluation/evaluation-report.md)
- [Diverse evaluation JSON](evaluation/evaluation-results.json)
- [Diverse dataset](../../data/evaluation_emails_diverse.json)
- [Integration harness](../../scripts/integration_smoke.py)
