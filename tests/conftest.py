"""Fixtures de pytest: app con SQLite en memoria y usuarios ficticios (@example.com).

Ninguna contraseña ni SECRET_KEY se escribe en el repositorio: se generan al vuelo.
"""
import re
import secrets

import pytest

from app import create_app
from app.extensions import db, limiter
from app.models import Reporte, Usuario
from app.seguridad import hash_password

CORREO_RESIDENTE = "residente1@example.com"
CORREO_RESIDENTE_B = "residente2@example.com"
CORREO_ADMIN = "admin1@example.com"


def _contrasena_aleatoria() -> str:
    return secrets.token_urlsafe(18)  # 24 caracteres, cumple el mínimo de 12


@pytest.fixture
def entorno(monkeypatch):
    """Variables de entorno de prueba (como en desarrollo local: http, sin Secure)."""
    monkeypatch.setenv("SECRET_KEY", secrets.token_hex(32))
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    monkeypatch.setenv("SESSION_COOKIE_SECURE", "false")
    monkeypatch.delenv("FLASK_DEBUG", raising=False)
    return monkeypatch


def _crear_app(overrides=None):
    app = create_app({"TESTING": True, **(overrides or {})})
    with app.app_context():
        limiter.reset()  # el contador en memoria no debe arrastrarse entre pruebas
    return app


@pytest.fixture
def app(entorno):
    app = _crear_app()
    yield app
    with app.app_context():
        db.session.remove()
        db.drop_all()


@pytest.fixture
def app_sin_limite(entorno):
    """Desactiva solo el límite por IP para probar aislado el bloqueo por cuenta (T-01/T-23)."""
    app = _crear_app({"RATELIMIT_ENABLED": False})
    yield app
    with app.app_context():
        db.session.remove()
        db.drop_all()


def crear_usuario(app, correo=CORREO_RESIDENTE, rol="residente", activo=True, nombre="Ana Prueba"):
    contrasena = _contrasena_aleatoria()
    with app.app_context():
        usuario = Usuario(
            correo=correo,
            nombre=nombre,
            apartamento="4B",
            rol=rol,
            activo=activo,
            password_hash=hash_password(contrasena),
        )
        db.session.add(usuario)
        db.session.commit()
    return correo, contrasena


@pytest.fixture
def residente(app):
    return crear_usuario(app)


@pytest.fixture
def residente_b(app):
    return crear_usuario(app, correo=CORREO_RESIDENTE_B)


@pytest.fixture
def admin(app):
    return crear_usuario(app, correo=CORREO_ADMIN, rol="admin", nombre="Admin Prueba")


def id_de_usuario(app, correo) -> int:
    with app.app_context():
        return db.session.scalars(db.select(Usuario.id).filter_by(correo=correo)).one()


def crear_reporte(app, correo, titulo="Fuga en el baño", categoria="plomeria", estado="abierto"):
    """Crea un reporte ficticio directamente en la BD y devuelve su id."""
    with app.app_context():
        reporte = Reporte(
            usuario_id=id_de_usuario(app, correo),
            titulo=titulo,
            categoria=categoria,
            descripcion="Descripción ficticia de prueba.",
            estado=estado,
            solucion="Solución ficticia." if estado == "cerrado" else None,
        )
        db.session.add(reporte)
        db.session.commit()
        return reporte.id


def obtener_reporte(app, reporte_id):
    with app.app_context():
        reporte = db.session.get(Reporte, reporte_id)
        db.session.expunge(reporte)
        return reporte


def cliente_con_sesion(app, credenciales):
    client = app.test_client()
    respuesta = iniciar_sesion(client, *credenciales)
    assert respuesta.status_code == 302, "El inicio de sesión de prueba falló"
    return client


def csrf_actual(client) -> str:
    """Token CSRF de la sesión del cliente (se toma del formulario de logout del inicio)."""
    return token_csrf(client.get("/").get_data(as_text=True))


def token_csrf(html: str) -> str:
    coincidencia = re.search(r'name="csrf_token" type="hidden" value="([^"]+)"', html)
    assert coincidencia, "No se encontró el token CSRF en el formulario"
    return coincidencia.group(1)


def iniciar_sesion(client, correo, contrasena, follow_redirects=False):
    html = client.get("/login").get_data(as_text=True)
    return client.post(
        "/login",
        data={"correo": correo, "contrasena": contrasena, "csrf_token": token_csrf(html)},
        follow_redirects=follow_redirects,
    )
