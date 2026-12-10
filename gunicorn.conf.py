"""Gunicorn production settings."""
import os

bind = f"0.0.0.0:{os.environ.get('PORT', '8000')}"
workers = int(os.environ.get("WEB_CONCURRENCY", "2"))
threads = 4
timeout = 30
accesslog = "-"
forwarded_allow_ips = "*"
proxy_allow_from = "*"
