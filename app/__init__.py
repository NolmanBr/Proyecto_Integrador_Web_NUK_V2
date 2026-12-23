"""Fábrica de la aplicación PH Reportes."""
from flask import Flask, jsonify, request
from flask_login import current_user
from werkzeug.middleware.proxy_fix import ProxyFix

from .config import cargar_configuracion
from .extensions import csrf, db, limiter, login_manager

# Únicos endpoints accesibles sin sesión. "health" no devuelve datos, solo si el servicio vive.
ENDPOINTS_PUBLICOS = frozenset({"auth.login", "static", "health"})


def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__)

    # T-04 / H-06: la configuración sale solo de variables de entorno;
    # cargar_configuracion() lanza RuntimeError si falta SECRET_KEY o DATABASE_URL.
    app.config.update(cargar_configuracion())
    if overrides:
        app.config.update(overrides)  # solo lo usan las pruebas

    # T-29 / H-08: el modo depuración solo se acepta en local (http, SESSION_COOKIE_SECURE=false).
    # Con la configuración de producción (cookie Secure) la app se niega a arrancar si DEBUG está
    # activo (FLASK_DEBUG=1 o "flask run --debug"), para que el depurador de Werkzeug nunca se exponga.
    if app.config["DEBUG"] and app.config["SESSION_COOKIE_SECURE"]:
        raise RuntimeError("DEBUG activo fuera del entorno local: la app no arranca.")

    if app.config["BEHIND_PROXY"]:
        # T-01 / T-28: IP real del cliente y esquema https (x_proto=1) desde el proxy de Render.
        # x_for=2: el incidente del check 7 mostró que con x_for=1 la IP detectada cambiaba en
        # cada petición (Render añade más de un salto antes de llegar al contenedor), lo que
        # inutilizaba el límite de 5 intentos por minuto por IP. Ver docs/07-incidente.md.
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=2, x_proto=1)

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)  # T-09 / H-04: CSRF global
    limiter.init_app(app)

    from . import models  # noqa: F401  (registra los modelos antes de crear las tablas)
    from .admin import bp as admin_bp
    from .auth import bp as auth_bp
    from .cli import registrar_cli
    from .errores import registrar_errores
    from .logging_seguridad import registrar
    from .reportes import bp as reportes_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(reportes_bp)
    app.register_blueprint(admin_bp)
    registrar_cli(app)
    registrar_errores(app)  # H-08: 400, 403, 404, 405, 413, 429 y 500 con páginas genéricas

    @app.route("/health", methods=["GET"])
    @limiter.exempt  # Render y el monitoreo lo consultan seguido; no debe gastar el límite por IP
    def health():
        """Estado del servicio para Render y para el monitoreo (check 7). Sin datos internos."""
        try:
            db.session.execute(db.text("SELECT 1"))
        except Exception as error:
            # T-27 (fallo cerrado): si la base no responde, el servicio se declara no disponible.
            # Solo el nombre de la clase de la excepción va al log, nunca su mensaje (H-08).
            registrar("health_fallo", "error", excepcion=type(error).__name__)
            return jsonify(estado="error"), 503
        return jsonify(estado="ok")

    @app.before_request
    def denegar_por_defecto():
        # T-05 / H-02: denegar por defecto. Toda ruta exige sesión salvo la lista explícita
        # de públicas; una ruta nueva queda protegida aunque se olvide @login_required.
        if request.endpoint in ENDPOINTS_PUBLICOS or current_user.is_authenticated:
            return None
        return login_manager.unauthorized()  # redirige a /login

    @app.after_request
    def cabeceras_de_seguridad(respuesta):
        # T-08 / H-05: CSP restrictiva. Las plantillas no tienen scripts ni estilos en línea,
        # así que solo se permite lo propio ('self'); un <script> inyectado no se ejecuta.
        respuesta.headers["Content-Security-Policy"] = (
            "default-src 'self'; object-src 'none'; base-uri 'self'; "
            "form-action 'self'; frame-ancestors 'none'"
        )
        # T-02: HSTS. El navegador solo la aplica cuando llega por HTTPS (Render).
        respuesta.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        respuesta.headers["X-Content-Type-Options"] = "nosniff"
        # T-08: refuerzo de frame-ancestors para navegadores antiguos (el monitoreo también lo verifica).
        respuesta.headers["X-Frame-Options"] = "DENY"
        respuesta.headers["Referrer-Policy"] = "same-origin"
        return respuesta

    with app.app_context():
        # Crea las tablas si no existen (sin migraciones en esta etapa del proyecto).
        db.create_all()

    return app
