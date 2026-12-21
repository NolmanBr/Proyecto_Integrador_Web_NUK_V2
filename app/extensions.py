"""Extensiones de Flask, creadas sin app y enlazadas en create_app()."""
from flask import request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager, current_user
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect

# T-07: solo ORM (SQLAlchemy), consultas con parámetros ligados.
db = SQLAlchemy()

login_manager = LoginManager()
# T-03: "strong" invalida la sesión si cambian la IP o el agente de usuario del cliente.
login_manager.session_protection = "strong"
login_manager.login_view = "auth.login"
login_manager.login_message = "Inicia sesión para continuar."

# T-09 / H-04: CSRF activado globalmente para todos los formularios POST.
csrf = CSRFProtect()

# T-01 / T-28 / H-03: límite de intentos por IP.
# Se usa almacenamiento en memoria ("memory://"): cada proceso tiene su propio contador, así que
# gunicorn DEBE arrancar con 1 worker (--workers 1) para que el límite real sea 5 por minuto
# y no 5 × número de workers. Si se escala a varios workers, usar Redis como almacenamiento.
# Pendiente para el check 6: detrás del proxy de Render, get_remote_address verá la IP del
# proxy; hará falta ProxyFix (x_for=1) para limitar por la IP real del cliente.
# T-21 / T-22: además, límite global de 200 peticiones por hora por IP en todas las rutas.
# Ojo (check 6): sin ProxyFix, detrás del proxy de Render todos los clientes compartirían
# la IP del proxy y este límite sería global para toda la app.
limiter = Limiter(get_remote_address, storage_uri="memory://", default_limits=["200 per hour"])


@limiter.request_filter
def es_archivo_estatico() -> bool:
    # La hoja de estilos se pide en cada página; no debe consumir el límite global.
    return request.endpoint == "static"


def clave_usuario() -> str:
    """Clave de Flask-Limiter por USUARIO autenticado (T-21).

    El límite de reportes y comentarios es por cuenta, no por IP: varios residentes detrás
    de la misma red no se bloquean entre sí, y un residente no lo evade cambiando de IP.
    El limitador corre en before_request, antes de la verificación de sesión; sin sesión se
    usa la IP (esa petición termina igual redirigida a /login).
    """
    if current_user.is_authenticated:
        return f"usuario:{current_user.id}"
    return get_remote_address()
