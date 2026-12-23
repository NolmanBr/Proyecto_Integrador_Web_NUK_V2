"""Pruebas de /health (monitoreo y Render) y del soporte de proxy (check 6 y 7)."""
from app import create_app
from app.extensions import db, limiter

from .conftest import crear_usuario, token_csrf


def test_health_responde_ok_sin_iniciar_sesion(app):
    respuesta = app.test_client().get("/health")
    assert respuesta.status_code == 200  # no redirige a /login
    assert respuesta.get_json() == {"estado": "ok"}


def test_health_no_acepta_post(app):
    # Un POST no coincide con ninguna ruta pública: la regla "denegar por defecto" lo manda al login.
    respuesta = app.test_client().post("/health")
    assert respuesta.status_code == 302 and "/login" in respuesta.headers["Location"]


def test_health_lleva_las_cabeceras_de_seguridad(app):
    cabeceras = app.test_client().get("/health").headers
    assert "Content-Security-Policy" in cabeceras
    assert cabeceras["X-Content-Type-Options"] == "nosniff"
    assert cabeceras["X-Frame-Options"] == "DENY"


def test_health_no_gasta_el_limite_por_ip(app):
    client = app.test_client()
    # El límite global es de 200 por hora: 250 consultas seguidas no deben dar 429.
    assert all(client.get("/health").status_code == 200 for _ in range(250))


def test_health_con_la_base_caida_responde_503_generico(app, monkeypatch, capsys):
    def fallar(*args, **kwargs):
        raise RuntimeError("detalle-interno-secreto: SELECT 1 falló")

    monkeypatch.setattr(db.session, "execute", fallar)
    respuesta = app.test_client().get("/health")
    assert respuesta.status_code == 503
    assert respuesta.get_json() == {"estado": "error"}
    assert "detalle-interno-secreto" not in respuesta.get_data(as_text=True)
    salida = capsys.readouterr().out
    assert "evento=health_fallo" in salida and "excepcion='RuntimeError'" in salida
    assert "detalle-interno-secreto" not in salida  # el mensaje de la excepción no llega al log


# ------------------------------------------------------------- ProxyFix (IP real detrás de Render)


def _intento_de_login(client, correo, ip):
    # x_for=2: dos saltos en la cabecera (la IP real y un salto intermedio simulado), como en Render.
    cabeceras = {"X-Forwarded-For": f"{ip}, 10.0.0.1"}
    html = client.get("/login", headers=cabeceras).get_data(as_text=True)
    return client.post(
        "/login",
        data={"correo": correo, "contrasena": "contrasena-equivocada", "csrf_token": token_csrf(html)},
        headers=cabeceras,
    ).status_code


def _app_con(entorno, **extra):
    app = create_app({"TESTING": True, **extra})
    with app.app_context():
        limiter.reset()
    return app


def test_con_proxy_cada_ip_real_tiene_su_propio_limite(entorno):
    app = _app_con(entorno, BEHIND_PROXY=True)
    correo, _ = crear_usuario(app)
    client = app.test_client()
    for _ in range(5):
        assert _intento_de_login(client, correo, "203.0.113.10") == 200
    assert _intento_de_login(client, correo, "203.0.113.10") == 429
    # Otra persona, con otra IP real, no queda bloqueada por la primera.
    assert _intento_de_login(client, correo, "203.0.113.20") == 200


def test_sin_proxy_la_cabecera_no_se_cree_y_no_se_puede_evadir_el_limite(entorno):
    app = _app_con(entorno)  # BEHIND_PROXY apagado (valor por defecto)
    correo, _ = crear_usuario(app)
    client = app.test_client()
    for i in range(5):
        assert _intento_de_login(client, correo, f"203.0.113.{i}") == 200
    # Cambiar X-Forwarded-For no da intentos nuevos: el sexto sigue bloqueado.
    assert _intento_de_login(client, correo, "203.0.113.99") == 429


def test_behind_proxy_esta_apagado_por_defecto(app):
    assert app.config["BEHIND_PROXY"] is False
