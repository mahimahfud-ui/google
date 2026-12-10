"""Flask application factory."""
from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler

from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

from app.capture import init_capture
from app.config import Config
from app.routes import main


def create_app(config_object: type[Config] = Config) -> Flask:
    """Build and configure the application instance."""
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.config.from_object(config_object)
    app.config["MAX_CONTENT_LENGTH"] = config_object.MAX_CONTENT_LENGTH
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)  # type: ignore[method-assign]
    _configure_logging(app)
    init_capture(app)
    app.register_blueprint(main)
    return app


def _configure_logging(app: Flask) -> None:
    logger = logging.getLogger("adminlog")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.handlers.clear()
    fmt = logging.Formatter("%(message)s")
    try:
        fh = RotatingFileHandler(
            app.config["LOG_FILE"],
            maxBytes=2_000_000,
            backupCount=3,
            encoding="utf-8",
        )
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    except OSError:
        pass
    ch = logging.StreamHandler(sys.stdout)
    ch.setFormatter(fmt)
    logger.addHandler(ch)
