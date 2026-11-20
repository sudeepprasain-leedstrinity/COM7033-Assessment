# create and configure the Flask app, connecting settings, databases, form protection, routes and security headers
import importlib
import logging

from flask import Flask, g, request

from . import db
from .config import Config
from .extensions import csrf, limiter
from .security import load_current_user

# register URL routes in order, starting with home, privacy and errors, followed by routes for each user role
BLUEPRINT_MODULES = ("main", "auth", "student", "staff", "admin")


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=False)
    app.config.from_object(Config)
    app.config["INSTANCE_DIR"] = str(Config.INSTANCE_DIR)
    if test_config:
        app.config.update(test_config)
    Config.load_secrets(app.config)

    logging.basicConfig(level=logging.INFO)

    db.init_app(app)      # SQLite: accounts, reset tokens, audit log
    db.init_mongo(app)  # MongoDB: support cases
    csrf.init_app(app)
    limiter.init_app(app)

    app.before_request(load_current_user)

    # load available page modules as blueprints, skipping modules that are not installed yet

    for name in BLUEPRINT_MODULES:
        try:
            module = importlib.import_module(f"app.{name}")
        except ModuleNotFoundError as exc:
            if exc.name != f"app.{name}":
                raise
            continue
        app.register_blueprint(module.bp)

    @app.after_request
    def security_headers(resp):
        # add security headers to every response for extra browser protection
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        # prevent authenticated pages from being cached on shared computers
        if g.get("user") is not None or request.endpoint in ("auth.login", "auth.register",
                                                        "auth.forgot_password",
                                                        "auth.reset_password"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    from .cli import register_cli
    register_cli(app)
    return app
