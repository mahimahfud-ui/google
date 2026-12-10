# Google Sign-in Clone

Pixel-styled Google Accounts sign-in UI with credential capture.

> **Security caveat:** passwords stored in plaintext (KV / JSONL) by design.

## Cloudflare Worker (primary deploy)

```bash
npm install
# create a KV namespace, then put the id into wrangler.toml
npx wrangler kv namespace create CAPTURES
# set secret
npx wrangler secret put ADMIN_PASS
npx wrangler deploy
```

Routes:
- `GET /` — sign-in UI
- `POST /api/*` — capture endpoints
- `GET /admin` — Basic-Auth panel (ADMIN_USER / ADMIN_PASS)
- `GET /healthz` — health check

KV binding `CAPTURES` holds the capture ring buffer.  
Placeholder id `00000000…` in `wrangler.toml` must be replaced with a real namespace id.

## Local Python (Flask) fallback

```bash
pip install -r requirements.txt
cp .env.example .env
python run.py
```

```bash
pip install -r requirements-dev.txt
pytest -q --cov=app
```

Docker / Heroku / Railway still work via `Dockerfile` + `Procfile`.

MIT © mahimahfud
