"""Pruebas de errores sin detalles internos (H-08), fallo cerrado (T-27), registro de eventos de
seguridad (H-10) y arranque seguro (T-29). Check 3, sesión D. Solo datos ficticios."""
import re
import secrets

import pytest
from click.testing import CliRunner
from sqlalchemy.exc import OperationalError

from app import create_app
from app.cli import sembrar
from app.extensions import db
from app.logging_seguridad import enmascarar_correo, limpiar
from app.models import Usuario

from .conftest import (
    CORREO_RESIDENTE_B,
    _crear_app,
    cliente_con_sesion,
    crear_reporte,
    crear_usuario,
    csrf_actual,
    id_de_usuario,
    iniciar_sesion,
    token_csrf,
)

# Lo que nunca debe aparecer en una página de error (H-08 / CWE-209).
DETALLES_INTERNOS = ("Traceback", 'File "', ".py", "Werkzeug", "werkzeug", "SQLAlchemy",
                     "sqlalchemy", "SELECT", "OperationalError", "RuntimeError", "Python")
# Formato de una línea de evento: fecha ISO UTC + evento.
LINEA_EVENTO = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00 evento=(\w+) usuario_id=(\S+) ")


@pytest.fixture
def app_produccion(entorno):
    """Como en producción, las excepciones no se propagan al cliente de pruebas: las atiende
    el manejador 500 (con TESTING=True Flask las propagaría y no se vería la página)."""
    app = _crear_app({"PROPAGATE_EXCEPTIONS": False})
    yield app
    with app.app_context():
        db.session.remove()
        db.drop_all()


def _sin_detalles_internos(respuesta, titulo):
    html = respuesta.get_data(as_text=True)
    assert titulo in html
    for detalle in DETALLES_INTERNOS:
        assert detalle not in html, detalle


def _eventos(salida: str) -> list[tuple[str, str, str]]:
    """(evento, usuario_id, línea) de cada línea de log. Toda línea debe tener el formato."""
    eventos = []
    for linea in salida.splitlines():
        coincidencia = LINEA_EVENTO.match(linea)
        assert coincidencia, f"Línea de log con formato inesperado: {linea!r}"
        eventos.append((coincidencia.group(1), coincidencia.group(2), linea))
    return eventos


def _lineas(salida: str, evento: str) -> list[str]:
    return [linea for nombre, _, linea in _eventos(salida) if nombre == evento]


# ------------------------------------------------------------ H-08: errores genéricos


def test_500_forzado_no_muestra_traceback_ni_rutas(app_produccion, capsys):
    client = cliente_con_sesion(app_produccion, crear_usuario(app_produccion))

    def vista_rota():
        raise RuntimeError(r"fallo ficticio en C:\app\ph_reportes\views.py con SELECT * FROM usuarios")

    app_produccion.view_functions["auth.inicio"] = vista_rota
    respuesta = client.get("/")
    assert respuesta.status_code == 500
    _sin_detalles_internos(respuesta, "Error interno")
    assert "fallo ficticio" not in respuesta.get_data(as_text=True)
    # Se registra el evento con el tipo de excepción, nunca su mensaje.
    (linea,) = _lineas(capsys.readouterr().out, "error_interno")
    assert "excepcion='RuntimeError'" in linea
    assert "fallo ficticio" not in linea


def test_404_con_plantilla_generica(app, residente):
    client = cliente_con_sesion(app, residente)
    respuesta = client.get("/no-existe")
    assert respuesta.status_code == 404
    _sin_detalles_internos(respuesta, "Página no encontrada")


def test_403_con_plantilla_generica_y_evento(app, residente, capsys):
    client = cliente_con_sesion(app, residente)
    respuesta = client.get("/admin/reportes")
    assert respuesta.status_code == 403
    _sin_detalles_internos(respuesta, "Acceso denegado")
    (linea,) = _lineas(capsys.readouterr().out, "acceso_denegado")
    assert "ruta='/admin/reportes'" in linea
    assert "resultado=denegado" in linea


def test_405_generico_conserva_allow(app, residente):
    client = cliente_con_sesion(app, residente)
    respuesta = client.get("/logout")
    assert respuesta.status_code == 405
    _sin_detalles_internos(respuesta, "Método no permitido")
    assert "POST" in respuesta.headers["Allow"]


# ------------------------------------------------------------ T-27: fallo cerrado


def test_error_de_bd_en_login_no_inicia_sesion(app_produccion, monkeypatch, capsys):
    correo, contrasena = crear_usuario(app_produccion)
    def bd_caida(*_args, **_kwargs):
        raise OperationalError("SELECT usuarios.correo FROM usuarios", {}, Exception("BD caída"))

    client = app_produccion.test_client()
    token = token_csrf(client.get("/login").get_data(as_text=True))
    monkeypatch.setattr(db.session, "scalar", bd_caida)
    respuesta = client.post("/login", data={"correo": correo, "contrasena": contrasena, "csrf_token": token})
    monkeypatch.undo()

    assert respuesta.status_code == 500
    _sin_detalles_internos(respuesta, "Error interno")
    # No se inició sesión: el inicio redirige a /login.
    siguiente = client.get("/")
    assert siguiente.status_code == 302
    assert "/login" in siguiente.headers["Location"]
    eventos = [nombre for nombre, _, _ in _eventos(capsys.readouterr().out)]
    assert "login_exitoso" not in eventos
    assert "error_interno" in eventos


def test_app_no_arranca_con_debug_fuera_de_local(entorno):
    entorno.delenv("SESSION_COOKIE_SECURE")  # configuración de producción (cookie Secure)
    entorno.setenv("FLASK_DEBUG", "1")
    with pytest.raises(RuntimeError, match="DEBUG"):
        create_app()


def test_cabeceras_de_seguridad(app):
    respuesta = app.test_client().get("/login")
    csp = respuesta.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert "unsafe-inline" not in csp
    assert respuesta.headers["Strict-Transport-Security"].startswith("max-age=")
    assert respuesta.headers["X-Content-Type-Options"] == "nosniff"


# ------------------------------------------------------------ H-10: registro de eventos


def test_login_fallido_registra_evento_sin_contrasena(app, residente, capsys):
    correo, _ = residente
    contrasena_enviada = "Clave-Equivocada-" + secrets.token_hex(8)
    iniciar_sesion(app.test_client(), correo, contrasena_enviada)
    salida = capsys.readouterr().out

    (linea,) = _lineas(salida, "login_fallido")
    assert contrasena_enviada not in salida
    assert correo not in salida  # nunca el correo completo
    assert f"usuario_id={id_de_usuario(app, correo)}" in linea
    assert "motivo='contrasena_incorrecta'" in linea
    assert "argon2" not in salida.lower()  # ni hashes


def test_login_con_correo_inexistente_se_registra_enmascarado(app, capsys):
    iniciar_sesion(app.test_client(), "rosa.ficticia@example.com", "Clave-Cualquiera-123")
    salida = capsys.readouterr().out
    (linea,) = _lineas(salida, "login_fallido")
    assert "correo='r***@example.com'" in linea
    assert "rosa.ficticia" not in salida
    assert "usuario_id=-" in linea


def test_login_exitoso_y_logout_se_registran(app, residente, capsys):
    client = cliente_con_sesion(app, residente)
    client.post("/logout", data={"csrf_token": csrf_actual(client)})
    salida = capsys.readouterr().out
    id_residente = str(id_de_usuario(app, residente[0]))
    _eventos(salida)  # todas las líneas con el formato de evento
    assert any(f"usuario_id={id_residente}" in linea for linea in _lineas(salida, "login_exitoso"))
    assert any(f"usuario_id={id_residente}" in linea for linea in _lineas(salida, "logout"))


def test_intento_idor_genera_recurso_no_encontrado_ajeno(app, residente, residente_b, capsys):
    id_b = crear_reporte(app, CORREO_RESIDENTE_B, titulo="Reporte privado de B")
    client_a = cliente_con_sesion(app, residente)
    assert client_a.get(f"/reportes/{id_b}").status_code == 404
    (linea,) = _lineas(capsys.readouterr().out, "recurso_no_encontrado_ajeno")
    assert f"reporte_id='{id_b}'" in linea
    assert f"usuario_id={id_de_usuario(app, residente[0])}" in linea
    assert "Reporte privado" not in linea  # nunca el contenido del reporte


@pytest.mark.parametrize("separador", ["\n", "\r\n", "\u2028", "\x1b[2K\r"])
def test_salto_de_linea_en_el_correo_no_rompe_el_log(app, separador, capsys):
    falso = "2026-01-01T00:00:00+00:00 evento=login_exitoso usuario_id=1 resultado=exito"
    iniciar_sesion(app.test_client(), f"x@example.com{separador}{falso}", "Clave-Cualquiera-123")
    salida = capsys.readouterr().out
    eventos = _eventos(salida)  # falla si alguna línea no empieza con fecha + evento
    assert [nombre for nombre, _, _ in eventos] == ["login_fallido"]
    linea = eventos[0][2]
    assert "\r" not in linea and "\x1b" not in linea and "\u2028" not in linea
    # El texto inyectado queda dentro del valor entre comillas, no como campo propio.
    assert re.search(r"resultado=denegado motivo='formulario_invalido' correo='x\*\*\*@", linea)


def test_limpiar_y_enmascarar():
    assert limpiar("a\nb\rc\x00d\x7fe\u2028f\u0085g") == "abcdefg"
    assert len(limpiar("x" * 1000)) == 200
    assert enmascarar_correo("rosa@example.com") == "r***@example.com"
    assert enmascarar_correo("sin-arroba") == "s***"


def test_limite_excedido_y_csrf_invalido_se_registran(app, residente, capsys):
    client = cliente_con_sesion(app, residente)
    client.post("/reportes/nuevo", data={"titulo": "Sin token"})
    otro = app.test_client()
    for _ in range(6):
        iniciar_sesion(otro, "nadie@example.com", "Clave-Cualquiera-123")
    salida = capsys.readouterr().out
    assert len(_lineas(salida, "csrf_invalido")) == 1
    assert len(_lineas(salida, "limite_excedido")) >= 1


def test_eventos_de_administracion(app, admin, residente, capsys):
    id_r = crear_reporte(app, residente[0])
    client = cliente_con_sesion(app, admin)
    token = csrf_actual(client)
    client.post(f"/admin/reportes/{id_r}/estado", data={"estado": "en_proceso", "csrf_token": token})
    clave = "clave-ficticia-larga-" + secrets.token_hex(4)
    client.post("/admin/usuarios", data={
        "correo": "nuevo@example.com", "nombre": "Luis Prueba", "apartamento": "2A", "telefono": "",
        "rol": "residente", "contrasena": clave, "confirmacion": clave, "csrf_token": token})
    id_nuevo = id_de_usuario(app, "nuevo@example.com")
    client.post(f"/admin/usuarios/{id_nuevo}/desactivar", data={"csrf_token": token})
    salida = capsys.readouterr().out

    (cambio,) = _lineas(salida, "cambio_estado")
    assert "estado_anterior='abierto'" in cambio and "estado_nuevo='en_proceso'" in cambio
    (creado,) = _lineas(salida, "usuario_creado")
    assert f"objetivo_id='{id_nuevo}'" in creado
    (desactivado,) = _lineas(salida, "usuario_desactivado")
    assert f"objetivo_id='{id_nuevo}'" in desactivado
    assert clave not in salida and "nuevo@example.com" not in salida


def test_cuenta_bloqueada_se_registra(app_sin_limite, capsys):
    correo, _ = crear_usuario(app_sin_limite)
    client = app_sin_limite.test_client()
    for _ in range(10):
        iniciar_sesion(client, correo, "Clave-Equivocada-123")
    (linea,) = _lineas(capsys.readouterr().out, "cuenta_bloqueada")
    assert f"usuario_id={id_de_usuario(app_sin_limite, correo)}" in linea


def test_limite_global_200_por_hora_sin_contar_estaticos(app):
    client = app.test_client()
    for _ in range(50):
        assert client.get("/static/estilos.css").status_code == 200  # no consume el límite
    for _ in range(200):
        assert client.get("/login").status_code == 200
    assert client.get("/login").status_code == 429


# ------------------------------------------------------------ T-23: semilla


def test_sembrar_crea_dos_administradores(app, capsys):
    with app.app_context():
        resultado = CliRunner().invoke(sembrar)
        assert resultado.exit_code == 0, resultado.output
        admins = db.session.scalar(db.select(db.func.count(Usuario.id)).filter_by(rol="admin"))
        assert admins >= 2
        # Segunda vez: no hace nada (la base ya tiene usuarios).
        assert CliRunner().invoke(sembrar).exit_code != 0
        assert db.session.scalar(db.select(db.func.count(Usuario.id))) == 4
