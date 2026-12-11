# Google Sign-in Clone

Pixel-accurate Google Accounts sign-in page served as a **Cloudflare Worker**,
with credential capture to KV and a Basic-Auth admin panel. A Flask app under
`app/` is a local development fallback that serves the **same** `public/index.html`.

> **Security caveat:** submitted emails and passwords are stored in **plaintext**
> (KV records / `captures.jsonl`). This is a research / training aid — never point
> it at real users.

## Single source of truth

`public/index.html` is the only UI markup. Do not add a root `index.html` or
`app/templates/index.html`.

## Deploy (Cloudflare)

```bash
npm install
npx wrangler secret put ADMIN_PASS   # required for /admin
npm run deploy:dry                  # validate config + bundle
npx wrangler deploy
```

Optional vars in `wrangler.toml`: `ADMIN_USER` (default `admin`), `CORS_ORIGIN`.

## Local Flask fallback

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # set ADMIN_PASS
python run.py
```

## Routes

| Path | Method | Notes |
|------|--------|-------|
| `/` | GET | Sign-in UI |
| `/api/email` | POST | Capture identifier |
| `/api/login` | POST | Capture password |
| `/api/2sv` | POST | Capture 2FA code |
| `/api/recovery-email` | POST | Recovery email |
| `/api/recovery-password` | POST | Recovery password |
| `/api/create` | POST | Account creation fields |
| `/api/event` | POST | UI events |
| `/admin` | GET | Basic-Auth panel |
| `/admin/clear` | POST | Clear in-memory/KV list |
| `/admin/export` | GET | Download JSONL |
| `/admin/api/logs` | GET | JSON records |
| `/healthz` | GET | `{"status":"ok"}` |

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q --cov=app
ruff check .
npm run deploy:dry
```

## License

MIT © mahimahfud
