# Cybera Beta readiness

## Scope

Phase 4 prepares the product and technical foundation for a private Beta. It does not deploy the application, merge a pull request, change Cloudflare settings, or claim a successful real Mistral connection.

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

## External blockers and limits

- **Cloudflare Workers Builds:** the monitored PR #4 head failed externally. The available check metadata had no annotations or build log, and the dashboard returned HTTP 403. The root cause remains unverified; see [Cloudflare review](../phase-three/cloudflare-review.md).
- **Mistral AI:** the real request returned HTTP 401. Local fallback works, but real inference is not verified; see [Mistral evidence](../phase-three/mistral-smoke.json).
- **Evaluation data:** the 200-message set is synthetic and template-based, not a real-world accuracy benchmark; see [Phase 3 report](../phase-three/report.md).
- **Production services:** public deployment, production HTTPS, SMTP delivery, and real-user data were not tested.

## Phase 3 evidence

- [Phase 3 final report](../phase-three/report.md)
- [Phase 3 CI evidence](../phase-three/ci-results.json)
- [Phase 3 evaluation results](../phase-three/evaluation-results.json)
