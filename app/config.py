"""Configuración de la app leída SOLO desde variables de entorno.

T-04 / T-18 / H-06: ningún secreto ni valor por defecto sensible vive en el código.
Si falta un valor obligatorio, la app NO arranca (fallo cerrado).
"""
import os
from datetime import timedelta


def _obligatoria(nombre: str) -> str:
    """Devuelve la variable de entorno o detiene el arranque si falta o está vacía."""
    valor = os.environ.get(nombre, "").strip()
    if not valor:
        # T-04 / H-06: fallo cerrado; sin SECRET_KEY o DATABASE_URL la app no arranca.
        raise RuntimeError(f"Falta la variable de entorno obligatoria {nombre}.")
    return valor


def _booleana(nombre: str, por_defecto: bool) -> bool:
    valor = os.environ.get(nombre)
    if valor is None:
        return por_defecto
    return valor.strip().lower() in {"1", "true", "si", "sí", "yes", "on"}


def _url_base_de_datos() -> str:
    url = _obligatoria("DATABASE_URL")
    # Render entrega "postgres://..."; SQLAlchemy necesita el dialecto con el driver psycopg 3.
    if url.startswith("postgres://"):
        url = "postgresql+psycopg://" + url[len("postgres://"):]
    elif url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


def cargar_configuracion() -> dict:
    """Construye la configuración en el momento de crear la app (no al importar el módulo)."""
    return {
        # T-04 / H-06: SECRET_KEY solo desde el entorno; sin valor por defecto.
        "SECRET_KEY": _obligatoria("SECRET_KEY"),
        "SQLALCHEMY_DATABASE_URI": _url_base_de_datos(),
        "SQLALCHEMY_TRACK_MODIFICATIONS": False,
        # T-17 / T-29 / H-08: DEBUG apagado salvo que FLASK_DEBUG=1 lo active explícitamente en local.
        "DEBUG": _booleana("FLASK_DEBUG", False),
        # T-02: cookie de sesión no legible por JavaScript, solo por HTTPS y con SameSite=Lax.
        "SESSION_COOKIE_HTTPONLY": True,
        # Secure=True siempre; SESSION_COOKIE_SECURE=false SOLO en el .env local (http://127.0.0.1).
        "SESSION_COOKIE_SECURE": _booleana("SESSION_COOKIE_SECURE", True),
        "SESSION_COOKIE_SAMESITE": "Lax",
        # T-02: duración máxima de la sesión, 30 minutos.
        "PERMANENT_SESSION_LIFETIME": timedelta(minutes=30),
        # T-03: sin "recordarme". La cookie remember de Flask-Login no se emite nunca
        # (login_user(remember=False)); se endurece igual por si alguien la activa.
        "REMEMBER_COOKIE_HTTPONLY": True,
        "REMEMBER_COOKIE_SECURE": True,
        "REMEMBER_COOKIE_SAMESITE": "Lax",
        "REMEMBER_COOKIE_DURATION": timedelta(seconds=0),
        # T-01: limitador siempre encendido de forma explícita (no se hereda ningún estado previo).
        "RATELIMIT_ENABLED": True,
        # T-28: almacenamiento en memoria del limitador; válido porque gunicorn usa 1 worker.
        "RATELIMIT_STORAGE_URI": "memory://",
        # T-27: si el almacenamiento del limitador falla, se rechaza la petición (no se ignora).
        "RATELIMIT_SWALLOW_ERRORS": False,
        # T-01 / T-21 / T-28: detrás del proxy de Render el limitador solo vería la IP del proxy.
        # Con BEHIND_PROXY=true se confía en UNA cabecera X-Forwarded-For (la de Render) para
        # obtener la IP real del cliente. Solo activar donde hay un proxy de confianza delante;
        # en local y en las pruebas queda apagado (si no, un cliente podría falsear su IP).
        "BEHIND_PROXY": _booleana("BEHIND_PROXY", False),
        # T-08 / T-21 (DoS): ninguna petición puede traer un cuerpo de más de 16 KB; Werkzeug corta
        # con 413 antes de leer el formulario. El campo más largo (2000 caracteres, hasta 8 KB en
        # UTF-8 con caracteres de 4 bytes) más el token CSRF cabe de sobra.
        "MAX_CONTENT_LENGTH": 16 * 1024,
    }
