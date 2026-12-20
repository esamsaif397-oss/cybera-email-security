# Cybera Beta readiness

## Scope

Phase 4 prepares the product and technical foundation for a private Beta. It does not deploy the application, merge a pull request, change Cloudflare settings, or claim a successful real Mistral connection.

**Beta release status: blocked pending external Cloudflare diagnosis, a valid secure Mistral key and successful real connection, and explicit production/deployment approval.**

## Implemented improvements

### Technical

- Replaced the process-local rate limiter with a fixed-window limiter stored in the SQLite `rate_limits` table.
- Rate-limit updates use an atomic SQLite `UPDATE`, so separate app instances using the same database share the same counters.
- Added `GET /health`, returning only `{"status":"ok"}` with the normal security headers.
- Added a regression test that alternates requests between two app instances and verifies the shared limit and stored count.

### Product and accessibility

- Added `aria-expanded` and `aria-controls` to the mobile navigation button.
- Added Escape-key handling to close the mobile navigation and synchronize `aria-expanded`.
- Made the browser smoke-test output path configurable with `--output`, preventing Beta runs from overwriting Phase 3 evidence.

## Local verification

- `.venv/bin/pytest -q` — **36 passed**.
- PR #5 GitHub Actions run `50470091714` / job `155728942311` — **success**, with `36 passed in 5.42s` in the CI log.
- `.venv/bin/bandit -r app scripts -q` — **no issues**.
- `pip-audit` for both requirements files — **no known vulnerabilities**; `pip check` — **clean**.
- Python compilation and `git diff --check` — **passed**.
- Advanced synthetic evaluation remains **99.00% exact-label accuracy**, **99.49% macro F1**, and **100% binary metrics** on the 200-message set.
- Browser smoke test with Chromium: **24 page checks** at desktop 1280×900 and mobile 390×844; no horizontal overflow or unexpected JavaScript errors.
- Mobile navigation opens with `aria-expanded=true` and closes with Escape; sender/upload scan modes and valid PDF downloads passed.
- Browser evidence: [ui-smoke-results.json](ui-smoke-results.json).

The rate limiter is shared only between workers using the same SQLite database. A multi-host deployment still needs an external shared rate-limit store or a reverse-proxy limit.

## Beta rollout checklist

Before any public or customer-visible Beta release:

- Configure a strong `SECRET_KEY`, `APP_ENV=production`, HTTPS, and `SESSION_COOKIE_SECURE=1`.
- Configure SMTP and verify activation/password-reset delivery; development-only links must not be exposed in production.
- Use persistent storage and tested SQLite backups; plan a managed database if the deployment outgrows a single small SQLite instance.
- Run the full pytest, Bandit, pip-audit, compiler, browser, backup/restore, and limited loopback load checks.
- If Mistral is enabled, provide a valid secure demo key and verify a real API connection before claiming AI success.
- Review the Cloudflare dashboard build log and external build configuration with an authorized Cloudflare user. No Cloudflare setting was changed in this work.
- Obtain explicit approval before deployment or merging any pull request.

## PR #5 final monitoring

- Monitored head: `f830b0e84fec4e5f22d15bba9dd668138600d621`.
- GitHub Actions completed successfully: run `50470091714`, job `155728942311`, **36 passed in 5.42s**.
- Cloudflare Workers Builds completed with `failure`: check run `155728872981`, build ID `ef51bfd4-5b1b-4447-bcf3-598e812cdeb5`, duration 23 seconds.
- The Cloudflare check has zero annotations and no error text; the dashboard returned HTTP 403. No root cause is claimed and no Cloudflare setting was changed.
- Machine-readable evidence: [ci-results.json](ci-results.json). These identifiers describe the monitored code head; a documentation-only follow-up can create new build IDs visible on PR #5.

## External blockers and limits

- **Cloudflare Workers Builds:** PR #4 and PR #5 heads failed externally. The available check metadata had no annotations or build log, and the dashboard returned HTTP 403. The root cause remains unverified; see [Cloudflare review](../phase-three/cloudflare-review.md) and [PR #5 CI evidence](ci-results.json).
- **Mistral AI:** the real request returned HTTP 401. Local fallback works, but real inference is not verified; see [Mistral evidence](../phase-three/mistral-smoke.json).
- **Evaluation data:** the 200-message set is synthetic and template-based, not a real-world accuracy benchmark; see [Phase 3 report](../phase-three/report.md).
- **Production services:** public deployment, production HTTPS, SMTP delivery, and real-user data were not tested.

## Phase 3 evidence

- [Phase 3 final report](../phase-three/report.md)
- [Phase 3 CI evidence](../phase-three/ci-results.json)
- [Phase 3 evaluation results](../phase-three/evaluation-results.json)
