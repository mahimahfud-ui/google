# Google Sign-in Clone

Pixel-styled Google Accounts sign-in UI with Flask credential capture.

> **Security caveat:** passwords stored in plaintext JSONL by design.

## Quickstart
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python run.py
```

## Tests
```bash
pip install -r requirements-dev.txt
pytest -q --cov=app
```

MIT © mahimahfud
