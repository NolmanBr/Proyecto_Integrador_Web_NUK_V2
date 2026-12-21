"""Pruebas de autenticación segura (sesión A del check 3)."""
import secrets

import pytest
from click.testing import CliRunner

from app import auth, create_app
from app.auth import MENSAJE_ERROR_LOGIN
from app.cli import crear_usuario as comando_crear_usuario
from app.extensions import db
from app.models import Usuario
from app.seguridad import HASH_FICTICIO

from .conftest import crear_usuario, iniciar_sesion, token_csrf


def test_login_correcto_redirige_al_inicio(app, residente):
    client = app.test_client()
    respuesta = iniciar_sesion(client, *residente)
    assert respuesta.status_code == 302
    assert respuesta.headers["Location"].endswith("/")

    inicio = client.get("/")
    assert inicio.status_code == 200
    assert "Hola, Ana Prueba (residente)" in inicio.get_data(as_text=True)


def test_login_incorrecto_muestra_mensaje_generico(app, residente):
    correo, _ = residente
    respuesta = iniciar_sesion(app.test_client(), correo, "contrasena-equivocada")
    assert respuesta.status_code == 200
    assert MENSAJE_ERROR_LOGIN in respuesta.get_data(as_text=True)


def test_mensaje_identico_usuario_inexistente_y_contrasena_incorrecta(app, residente):
    correo, _ = residente
    r_mala = iniciar_sesion(app.test_client(), correo, "contrasena-equivocada")
    r_inexistente = iniciar_sesion(app.test_client(), "nadie@example.com", "contrasena-equivocada")

    assert r_mala.status_code == r_inexistente.status_code == 200
    assert MENSAJE_ERROR_LOGIN in r_mala.get_data(as_text=True)
    assert MENSAJE_ERROR_LOGIN in r_inexistente.get_data(as_text=True)
    # Fuera del token CSRF (aleatorio) y del correo reescrito en el campo, la página es la misma.
    def normalizar(respuesta, correo_enviado):
        html = respuesta.get_data(as_text=True)
        html = html.replace(token_csrf(html), "TOKEN").replace(correo_enviado, "CORREO")
        return html

    assert normalizar(r_mala, correo) == normalizar(r_inexistente, "nadie@example.com")


def test_hash_guardado_es_argon2id(app, residente):
    with app.app_context():
        usuario = db.session.scalars(
            db.select(Usuario).filter_by(correo=residente[0])
        ).one()
        assert usuario.password_hash.startswith("$argon2id$")
        assert residente[1] not in usuario.password_hash


def test_bloqueo_tras_10_fallos_aunque_la_contrasena_sea_correcta(app_sin_limite):
    correo, contrasena = crear_usuario(app_sin_limite)
    client = app_sin_limite.test_client()
    for _ in range(10):
        r = iniciar_sesion(client, correo, "contrasena-equivocada")
        assert MENSAJE_ERROR_LOGIN in r.get_data(as_text=True)

    with app_sin_limite.app_context():
        usuario = db.session.scalars(db.select(Usuario).filter_by(correo=correo)).one()
        assert usuario.bloqueado_hasta is not None

    r = iniciar_sesion(client, correo, contrasena)
    assert r.status_code == 200
    assert MENSAJE_ERROR_LOGIN in r.get_data(as_text=True)
    assert client.get("/").status_code == 302  # sigue sin sesión


def test_cuenta_inactiva_recibe_mensaje_generico(app):
    correo, contrasena = crear_usuario(app, correo="inactivo@example.com", activo=False)
    r = iniciar_sesion(app.test_client(), correo, contrasena)
    assert MENSAJE_ERROR_LOGIN in r.get_data(as_text=True)


def test_sexto_intento_en_un_minuto_devuelve_429(app, residente):
    correo, _ = residente
    client = app.test_client()
    for _ in range(5):
        assert iniciar_sesion(client, correo, "contrasena-equivocada").status_code == 200
    assert iniciar_sesion(client, correo, "contrasena-equivocada").status_code == 429


def test_logout_por_get_no_funciona_y_por_post_si(app, residente):
    client = app.test_client()
    iniciar_sesion(client, *residente)

    assert client.get("/logout").status_code == 405
    assert client.get("/").status_code == 200  # la sesión sigue abierta

    # POST sin token CSRF → rechazado.
    assert client.post("/logout").status_code == 400
    assert client.get("/").status_code == 200

    html = client.get("/").get_data(as_text=True)
    r = client.post("/logout", data={"csrf_token": token_csrf(html)})
    assert r.status_code == 302
    assert r.headers["Location"].endswith("/login")
    assert client.get("/").status_code == 302  # ya no hay sesión


def test_cookie_de_sesion_httponly_samesite_lax(app, residente):
    r = iniciar_sesion(app.test_client(), *residente)
    cookie = next(c for c in r.headers.getlist("Set-Cookie") if c.startswith("session="))
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie
    assert "remember_token" not in " ".join(r.headers.getlist("Set-Cookie"))


def test_cookie_secure_por_defecto(entorno):
    entorno.delenv("SESSION_COOKIE_SECURE")
    app = create_app({"TESTING": True})
    assert app.config["SESSION_COOKIE_SECURE"] is True
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
    assert app.config["PERMANENT_SESSION_LIFETIME"].total_seconds() == 30 * 60
    assert app.config["DEBUG"] is False


def test_app_no_arranca_sin_secret_key(entorno):
    entorno.delenv("SECRET_KEY")
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app()


def test_crear_usuario_rechaza_contrasena_corta(app):
    corta = secrets.token_hex(4)  # 8 caracteres
    entrada = "\n".join(
        ["nuevo@example.com", "Luis Prueba", "2A", "", "residente", corta, corta]
    ) + "\n"
    with app.app_context():
        resultado = CliRunner().invoke(comando_crear_usuario, input=entrada)
        assert resultado.exit_code != 0
        assert "al menos 12 caracteres" in resultado.output
        assert db.session.scalars(
            db.select(Usuario).filter_by(correo="nuevo@example.com")
        ).one_or_none() is None


def test_crear_usuario_guarda_hash_argon2id(app):
    clave = secrets.token_urlsafe(18)
    entrada = "\n".join(
        ["admin2@example.com", "Admin Prueba", "Adm", "", "admin", clave, clave]
    ) + "\n"
    with app.app_context():
        resultado = CliRunner().invoke(comando_crear_usuario, input=entrada)
        assert resultado.exit_code == 0, resultado.output
        assert clave not in resultado.output  # la contraseña no se muestra
        usuario = db.session.scalars(
            db.select(Usuario).filter_by(correo="admin2@example.com")
        ).one()
        assert usuario.rol == "admin"
        assert usuario.password_hash.startswith("$argon2id$")


def test_login_descarta_la_sesion_previa_fijacion(app, residente):
    # T-03: un valor sembrado en la sesión ANTES del login (como haría un atacante que
    # prepara la sesión de la víctima) no debe sobrevivir al inicio de sesión.
    client = app.test_client()
    with client.session_transaction() as sesion:
        sesion["marcador"] = "valor-del-atacante"
    cookie_antes = client.get_cookie("session").value

    respuesta = iniciar_sesion(client, *residente)
    assert respuesta.status_code == 302

    with client.session_transaction() as sesion:
        assert "marcador" not in sesion
        assert "_user_id" in sesion  # la sesión nueva sí es la del usuario autenticado
    assert client.get_cookie("session").value != cookie_antes


def test_correo_inexistente_verifica_contra_hash_ficticio(app, residente, monkeypatch):
    # T-17 / H-07 (CWE-204): sin medir tiempos, se comprueba que con un correo inexistente
    # se ejecuta igual la verificación Argon2 (contra HASH_FICTICIO), que es lo que iguala
    # el costo de la respuesta con el de un correo existente.
    llamadas = []
    verificar_original = auth.verificar_password

    def verificar_espia(hash_guardado, contrasena):
        llamadas.append(hash_guardado)
        return verificar_original(hash_guardado, contrasena)

    monkeypatch.setattr(auth, "verificar_password", verificar_espia)

    r = iniciar_sesion(app.test_client(), "nadie@example.com", "contrasena-equivocada")
    assert MENSAJE_ERROR_LOGIN in r.get_data(as_text=True)
    assert llamadas == [HASH_FICTICIO]

    # Contraste: con un correo existente se verifica contra el hash real del usuario.
    llamadas.clear()
    iniciar_sesion(app.test_client(), residente[0], "contrasena-equivocada")
    assert len(llamadas) == 1
    assert llamadas[0] != HASH_FICTICIO
    assert llamadas[0].startswith("$argon2id$")
