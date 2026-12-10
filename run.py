"""Dev entrypoint: `python run.py`."""
from __future__ import annotations

from app import create_app
from app.config import Config

app = create_app()


def main() -> None:
    cfg = Config
    print("=" * 66)
    print(" Google sign-in clone")
    print(f" Page   : http://{cfg.HOST}:{cfg.PORT}/")
    print(f" Admin  : http://{cfg.HOST}:{cfg.PORT}/admin")
    print(f" User   : {cfg.ADMIN_USER}")
    print(f" Pass   : {cfg.ADMIN_PASS}")
    print(f" Log    : {cfg.LOG_FILE}")
    print(f" Capture: {cfg.CAPTURE_FILE}")
    print("=" * 66)
    app.run(host=cfg.HOST, port=cfg.PORT, debug=cfg.DEBUG)


if __name__ == "__main__":
    main()
