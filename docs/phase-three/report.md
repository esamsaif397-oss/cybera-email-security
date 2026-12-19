# Cybera Email Security AI — Phase 3 advanced testing report

## Scope

This branch adds an independent, repeatable Phase 3 evaluation and security hardening. It does not modify or merge PRs #1, #2, or #3, does not deploy the application, and does not change the Cloudflare integration.

## 1. Synthetic evaluation set

- `data/evaluation_emails.json` contains **200 unique synthetic messages**.
- Balanced labels: **50 safe, 50 phishing, 50 scam, 50 spoof**.
- Balanced languages: **100 Arabic and 100 English**.
- No real user messages or credentials are used. Sender domains are reserved example domains or official brand domains in synthetic safe examples.
- The evaluator is `scripts/evaluate_advanced.py`; it runs the local analyzer without a network request.

The evaluation-only `spoof` prediction is derived when a `brand_spoof` indicator accompanies a raw suspicious, phishing, or high-risk result. Raw results remain in `evaluation-results.json`. `suspicious` and `high_risk` are not silently merged into another class. Category metrics are one-vs-rest; binary metrics treat every non-safe prediction as an alert.

## 2. Analyzer results

### Before the classifier fix

The first run on the same 200-message set produced:

- Exact-label accuracy: **71.00%**.
- Macro F1: **70.09%**.
- Binary accuracy: **77.50%**.
- Binary false positives: **0**.
- Binary false negatives: **45**.
- Category errors: **58**.

The false negatives were reproduced and led to classifier regression tests rather than being hidden.

### After the classifier fix

Command: `.venv/bin/python -m scripts.evaluate_advanced`.

| Metric | Result |
| --- | ---: |
| Exact-label accuracy | **99.00%** |
| Macro precision | **100.00%** |
| Macro recall | **99.00%** |
| Macro F1 | **99.49%** |
| Binary accuracy / precision / recall / F1 | **100% / 100% / 100% / 100%** |
| Binary TP / FP / FN / TN | **150 / 0 / 0 / 50** |
| Arabic exact-label accuracy | **99.00%** |
| English exact-label accuracy | **99.00%** |

| True category | TP | FP | FN | TN | Accuracy | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| safe | 50 | 0 | 0 | 150 | 100.00% | 100.00% | 100.00% | 100.00% |
| phishing | 48 | 0 | 2 | 150 | 99.00% | 100.00% | 96.00% | 97.96% |
| scam | 50 | 0 | 0 | 150 | 100.00% | 100.00% | 100.00% | 100.00% |
| spoof | 50 | 0 | 0 | 150 | 100.00% | 100.00% | 100.00% | 100.00% |

The confusion matrix is in [evaluation-report.md](evaluation-report.md) and [evaluation-results.json](evaluation-results.json). The only two remaining exact-label differences are two phishing samples with an executable attachment that produce `high_risk` instead of `phishing`; both are still non-safe alerts. There are **0 binary false positives and 0 binary false negatives on this synthetic set**.

These numbers describe only this small, template-based synthetic set. They are not a guarantee of accuracy on real email traffic.

## 3. Security review and fixes

The following issues were found and fixed:

- Strong credential, personal-data, investment, prize, and direct-money indicators could fall through to `safe`; classification now handles those high-confidence cases, with Arabic urgency coverage.
- `/verification/resend` now has a three-attempts-per-minute rate limit.
- Changing the account email now invalidates outstanding reset tokens as well as verification tokens and sessions.
- CSV formula-injection protection now covers leading spaces, tabs, CR, and LF before `=`, `+`, `-`, or `@`.

Regression coverage was added in `tests/test_analyzer_quality.py`, `tests/test_app.py`, and `tests/test_phase_three_evaluation.py`.

Verification commands and results:

- `.venv/bin/pytest -q` — **34 passed**.
- `.venv/bin/bandit -r app scripts -q` — **no issues**.
- `.venv/bin/pip-audit -r requirements.txt` — **no known vulnerabilities**.
- `.venv/bin/pip-audit -r requirements-dev.txt` — **no known vulnerabilities**.
- `.venv/bin/pip check` — **no broken requirements**.
- PR #4 GitHub Actions run `50469276854` / job `155726349090` — **success**, with `34 passed in 7.70s` in the CI log.
- Existing tests also cover CSRF, XSS, SQL injection, upload validation, user isolation, session invalidation, and encrypted content.

## 4. Mistral AI smoke test

A real request was attempted with the environment-provided key and a synthetic text only. The API returned **HTTP 401**. The application correctly fell back to local heuristics, but **real Mistral inference was not verified**. The key was not printed, logged, committed, or included in the evidence. The mocked Mistral success/failure test remains passing.

Evidence: [mistral-smoke.json](mistral-smoke.json).

## 5. Browser testing

Command: `.venv/bin/python -m scripts.ui_smoke` using Playwright Chromium.

- Desktop viewport: **1280×900**.
- Mobile viewport: **390×844**.
- **24 page checks** (12 per viewport), covering public pages, login, dashboard, scan, history, settings, report, reset-password, and the 404 page.
- **0 horizontal-overflow findings** and **0 unexpected JavaScript errors**. The expected resource message for the intentional 404 page is excluded.
- Mobile navigation opened successfully; sender and upload scan modes switched successfully on both viewports.
- PDF download returned HTTP 200 with a valid `%PDF` header in both viewports; the recorded response was **20,841 bytes** per viewport.

Evidence: [ui-smoke-results.json](ui-smoke-results.json). Playwright is an optional local browser-test dependency and is not required by the normal pytest suite.

## 6. Backup and restore

The actual CLI commands `scripts/backup_db.py` and `scripts/backup_db.py --restore` were run against a temporary SQLite database.

- Backup and restore both passed.
- Backup and restored database size: **28,672 bytes** each.
- Restored login: **302**.
- Restored dashboard, history, report, and PDF: **200** each; PDF header valid.
- Restored data contained **1 user and 1 scan**.

Evidence: [backup-restore-results.json](backup-restore-results.json).

## 7. Limited performance/load test

Gunicorn was bound only to `127.0.0.1`; no public listener or deployment was created.

- Configuration: **1 worker, 4 threads, 8 concurrent clients**.
- Requests: **120**; all returned **HTTP 200**.
- Wall time: **121.78 ms**.
- Average request time: **7.45 ms**.
- p95: **10.68 ms**; maximum: **11.18 ms**.

Evidence: [performance-results.json](performance-results.json). This is a limited loopback smoke test, not a production capacity test.

## 8. Cloudflare Workers Builds

GitHub Actions tests passed for PRs #1–#3 and for the monitored PR #4 head `5fd49ef`. The external `Workers Builds: cybera-email-security` check failed for PRs #1–#3 and again for PR #4.

For PR #4, check run `155726373333` failed after 28 seconds with build ID `e5b20465-b36e-45b3-b06b-3cd6dec7fd5b`. The GitHub check metadata has zero annotations and no build log, and the Cloudflare dashboard URL returned HTTP 403 to this sandbox. The branch also has no local Wrangler/Worker build configuration to diagnose.

The external failure is confirmed; its root cause is **not available from the accessible evidence**. See [cloudflare-review.md](cloudflare-review.md) and [ci-results.json](ci-results.json). No Cloudflare setting or integration was changed. These identifiers describe the monitored code head; later documentation-only pushes can create new build IDs visible on PR #4.

## 9. Remaining limitations

- A valid secure demo Mistral key is still needed to verify real inference; the attempted key received 401.
- Cloudflare's detailed build log requires dashboard access.
- The synthetic evaluation is not a substitute for a larger, independently labeled real-world dataset.
- The existing rate limiter is process-local and needs a shared limiter for multi-worker production deployments.
- Public deployment, production HTTPS, SMTP delivery, and real-user data were intentionally not tested.

## Evidence index

- [200-message dataset](../../data/evaluation_emails.json)
- [Advanced evaluator](../../scripts/evaluate_advanced.py)
- [Evaluation report](evaluation-report.md)
- [Evaluation JSON evidence](evaluation-results.json)
- [Browser results](ui-smoke-results.json)
- [Backup/restore results](backup-restore-results.json)
- [Performance results](performance-results.json)
- [Mistral smoke result](mistral-smoke.json)
- [Cloudflare review](cloudflare-review.md)
- [Final PR #4 CI evidence](ci-results.json)
