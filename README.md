# Phishing Link Checker

An installable phishing-link checking service with a trained URL classifier, plain-English explanations, allow/block-list overrides, verdict history, staff reports, a Chromium extension, and a password-protected admin console. The bundled model is `artifacts/model-v1.0.0.joblib`; all URL analysis is performed locally from URL text, with no page fetches.

## Install with Docker Compose

Requirements: Docker Engine with the Compose plugin and a Chromium-based browser. On macOS, install and start [Docker Desktop](https://docs.docker.com/desktop/setup/install/mac-install/) before continuing. On Linux, install Docker Engine and the Compose plugin using the [official instructions](https://docs.docker.com/engine/install/).

1. Download or clone this repository.
2. Confirm Docker is installed and running:

   ```sh
   docker --version
   docker compose version
   ```

   If either command returns `command not found`, install Docker first. On macOS, open Docker Desktop and wait for it to finish starting; then open a new terminal and run these checks again. If you do not want to install Docker, use the [Local Python install](#local-python-install) instead.
3. Create secrets and start the service:

   ```sh
   cp .env.example .env
   python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
   ```

   Generate two separate values and replace both placeholders in `.env` (`PHISHING_API_KEY` must be at least 32 characters). Keep `.env` private; it is excluded from Git. Then run:

   ```sh
   docker compose up --build -d
   docker compose ps
   ```

   The service listens on `http://127.0.0.1:8000` by default. The health endpoint is `http://127.0.0.1:8000/health`. SQLite data and model artifacts persist in named Docker volumes.
4. Open `http://127.0.0.1:8000/console` and sign in with username `admin` and the `PHISHING_ADMIN_PASSWORD` from `.env`.
5. Install the extension:
   - In Chrome, Edge, or Brave, open `chrome://extensions/` (or the browser's equivalent) and enable **Developer mode**.
   - Choose **Load unpacked** and select the `extension/` folder.
   - Open the extension's **Extension Settings**, paste the `PHISHING_API_KEY`, and save. The API URL defaults to `http://127.0.0.1:8000`.
6. Test using the example `http://paypa1-security.xyz/login/verify`. The extension sends the URL to the local service and displays its warning page if the service returns a phishing verdict.

To expose the service beyond loopback, set `PHISHING_BIND_ADDRESS` in `.env` to the server's interface and place it behind HTTPS and a trusted reverse proxy. Do not expose the admin console over an untrusted network without TLS.

## Local Python install

Requires Python 3.10 or later. The included model was serialized with scikit-learn 1.8.0, which is pinned in `requirements.txt` to keep model loading compatible. Set both secrets before starting the API:

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export PHISHING_API_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
export PHISHING_ADMIN_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
uvicorn phishing_checker.api:app --host 127.0.0.1 --port 8000
```

The API refuses protected requests if the key is unset. The console requires HTTP Basic authentication using username `admin` and `PHISHING_ADMIN_PASSWORD`.

## Troubleshooting

- **Container is unhealthy:** run `docker compose logs --tail=100 phishing-checker`; check that ports are available and both secret values are set.
- **API returns 401:** copy the exact `PHISHING_API_KEY` from `.env` into the extension settings or `X-API-Key` header.
- **Console asks for credentials:** use username `admin` and the configured `PHISHING_ADMIN_PASSWORD`.
- **Extension reports an API error:** confirm the service is healthy, its URL is correct in extension settings, and the API key is current. The extension fails open if the service cannot be reached.
- **Model artifact errors:** verify that `artifacts/model-v1.0.0.joblib` exists and restart the service. In Compose, recreate the artifact volume only if it is safe to discard locally trained models.

## API

Protected API routes require the `X-API-Key` header and are limited to 120 requests per client IP per minute by default. Configure the limit with `PHISHING_RATE_LIMIT_PER_MIN`.

```sh
set -a; . ./.env; set +a
curl -sS -X POST http://127.0.0.1:8000/verdict \
  -H "X-API-Key: $PHISHING_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"url":"http://paypa1-security.xyz/login/verify"}'
```

`/verdict` accepts HTTP(S) URLs only and rejects malformed hosts, whitespace, and control characters. `/health` is public and does not expose configuration. API routes include `/verdict`, `/lists`, and `/report`; the console is available at `/console`, `/console/lists`, `/console/reports`, and `/console/models`.

## Tests and retraining

```sh
python3 -m pip install -r requirements-dev.txt
python3 -m pytest tests/ -v
```

The CLI can train a candidate model without activation, or activate a previously registered version:

```sh
python3 scripts/collect_data.py --phish-limit 2000 --benign-limit 3000
python3 scripts/retrain.py --preview
python3 scripts/retrain.py --activate v1.0.0-YYYYMMDDHHMMSS
```

With Docker, run `docker compose exec phishing-checker python scripts/retrain.py --preview`; activate a candidate only after reviewing its metrics.

## Operations and limitations

- The complete source bundle is `phishing-link-checker-project.zip`. `MODEL_CARD.md` reports held-out performance and limitations.
- The extension fails open if the API is unavailable; users can still browse, but that navigation will not have been checked.
- This release analyzes URLs only. It intentionally does not retrieve target pages; no unsandboxed fetch is performed.
- The default rate limiter is process-local. For multi-worker deployments, enforce a shared limit at the reverse proxy.
- Back up the `phishing-data` and `phishing-artifacts` Docker volumes before upgrades.
- The included trained model and its measured metrics are described in the model console. Classifier scores are risk signals, not guarantees; allow/block rules take precedence.

## Uninstall

- Remove **Phishing Link Checker** from the browser's extensions page.
- Docker install: from the project directory, run `docker compose down --volumes` to stop the service and permanently erase its database and model volumes. Remove the project directory and `.env` when no longer needed.
- Local Python install: stop Uvicorn with Ctrl-C, then remove the project directory (including `data/`) and its `.venv`.
