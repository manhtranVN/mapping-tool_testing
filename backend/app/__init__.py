# backend/app/__init__.py
from flask import Flask
from flask_cors import CORS

from .db import ensure_schema_migrations
from .routes.health import bp as health_bp
from .routes.scan import bp as scan_bp
from .routes.overview import bp as overview_bp
from .routes.profiles import bp as profiles_bp

def create_app():
    app = Flask(__name__)
    CORS(app)

    app.register_blueprint(health_bp)
    app.register_blueprint(profiles_bp)
    app.register_blueprint(scan_bp)
    app.register_blueprint(overview_bp)

    try:
        ensure_schema_migrations()
    except Exception:
        pass  # DB may not be ready yet during container startup

    return app
