"""Pruebas de endurecimiento de entradas: CSRF, listas blancas, inyección, XSS, límites,
redirecciones y búsqueda. Check 3, sesión C. Todos los datos son ficticios (@example.com)."""
import pytest

from app.extensions import db
from app.models import Comentario, HistorialEstado, Reporte, Usuario

from .conftest import (
    CORREO_RESIDENTE,
    CORREO_RESIDENTE_B,
    cliente_con_sesion,
    crear_reporte,
    csrf_actual,
    obtener_reporte,
    token_csrf,
)

DATOS_REPORTE = {
    "titulo": "Luz del pasillo dañada",
    "categoria": "electricidad",
    "descripcion": "La luz del pasillo del piso 4 no enciende desde ayer.",
}
XSS = "<script>alert(1)</script>"
INYECCION = "' OR 1=1 --"


def _contar(app, modelo):
    with app.app_context():
        return db.session.scalar(db.select(db.func.count(modelo.id)))


def _es_pagina_generica(respuesta, titulo):
    html = respuesta.get_data(as_text=True)
    assert titulo in html
    # Nada de detalles internos de Flask-WTF, Flask-Limiter ni Werkzeug.
    for detalle in ("CSRF token", "missing", "per hour", "per minute", "Traceback", "Werkzeug"):
        assert detalle not in html


# ------------------------------------------------------------ CSRF (T-09 / H-04)


def test_post_sin_token_csrf_crear_reporte_400(app, residente):
    client = cliente_con_sesion(app, residente)
    respuesta = client.post("/reportes/nuevo", data=DATOS_REPORTE)
    assert respuesta.status_code == 400
    _es_pagina_generica(respuesta, "Solicitud no válida")
    assert _contar(app, Reporte) == 0


def test_post_sin_token_csrf_cambiar_estado_400(app, admin, residente):
    id_r = crear_reporte(app, CORREO_RESIDENTE)
    client = cliente_con_sesion(app, admin)
    respuesta = client.post(f"/admin/reportes/{id_r}/estado", data={"estado": "en_proceso"})
    assert respuesta.status_code == 400
    _es_pagina_generica(respuesta, "Solicitud no válida")
    assert obtener_reporte(app, id_r).estado == "abierto"
    assert _contar(app, HistorialEstado) == 0


def test_post_sin_token_csrf_crear_usuario_400(app, admin):
    client = cliente_con_sesion(app, admin)
    datos = {
        "correo": "intruso@example.com",
        "nombre": "Intruso Ficticio",
        "apartamento": "1A",
        "rol": "admin",
        "contrasena": "contrasena-ficticia-larga",
        "confirmacion": "contrasena-ficticia-larga",
    }
    respuesta = client.post("/admin/usuarios", data=datos)
    assert respuesta.status_code == 400
    _es_pagina_generica(respuesta, "Solicitud no válida")
    assert _contar(app, Usuario) == 1  # solo el admin de la prueba


def test_token_csrf_falso_tambien_400(app, residente):
    client = cliente_con_sesion(app, residente)
    respuesta = client.post("/reportes/nuevo", data={**DATOS_REPORTE, "csrf_token": "token-falso"})
    assert respuesta.status_code == 400
    assert _contar(app, Reporte) == 0


@pytest.mark.parametrize(
    "ruta", ["/logout", "/reportes/1/comentarios", "/admin/usuarios/1/desactivar"]
)
def test_acciones_de_cambio_no_aceptan_get(app, admin, ruta):
    # Ninguna acción que cambie datos responde a GET (T-09).
    client = cliente_con_sesion(app, admin)
    assert client.get(ruta).status_code == 405


# ------------------------------------------------------------ listas blancas y longitudes


def test_categoria_fuera_de_lista_rechazada_sin_guardar(app, residente):
    client = cliente_con_sesion(app, residente)
    datos = {**DATOS_REPORTE, "categoria": "jardineria", "csrf_token": csrf_actual(client)}
    client.post("/reportes/nuevo", data=datos)
    assert _contar(app, Reporte) == 0


@pytest.mark.parametrize("estado", ["abierto", "hackeado", "cerrado' OR '1'='1"])
def test_estado_fuera_de_lista_rechazado_sin_guardar(app, admin, residente, estado):
    id_r = crear_reporte(app, CORREO_RESIDENTE)
    client = cliente_con_sesion(app, admin)
    respuesta = client.post(
        f"/admin/reportes/{id_r}/estado",
        data={"estado": estado, "solucion": "x", "csrf_token": csrf_actual(client)},
    )
    assert respuesta.status_code == 400
    assert obtener_reporte(app, id_r).estado == "abierto"
    assert _contar(app, HistorialEstado) == 0


@pytest.mark.parametrize(
    "cambios", [{"titulo": "x"}, {"descripcion": "x" * 3000}, {"titulo": "   x   "}]
)
def test_titulo_corto_y_descripcion_larga_rechazados(app, residente, cambios):
    client = cliente_con_sesion(app, residente)
    client.post("/reportes/nuevo", data={**DATOS_REPORTE, **cambios, "csrf_token": csrf_actual(client)})
    assert _contar(app, Reporte) == 0


def test_texto_libre_se_guarda_recortado(app, residente):
    client = cliente_con_sesion(app, residente)
    datos = {**DATOS_REPORTE, "titulo": "   Fuga en la cocina   ", "csrf_token": csrf_actual(client)}
    assert client.post("/reportes/nuevo", data=datos).status_code == 302
    with app.app_context():
        assert db.session.scalars(db.select(Reporte.titulo)).one() == "Fuga en la cocina"


@pytest.mark.parametrize(
    "cambios",
    [
        {"correo": "no-es-un-correo"},
        {"correo": "con espacios@example.com"},
        {"telefono": "<script>"},
        {"apartamento": "4B<script>"},
        {"rol": "superadmin"},
    ],
)
def test_crear_usuario_valida_formato(app, admin, cambios):
    client = cliente_con_sesion(app, admin)
    datos = {
        "correo": "nuevo@example.com",
        "nombre": "Nuevo Ficticio",
        "apartamento": "2C",
        "telefono": "+507 6000-0000",
        "rol": "residente",
        "contrasena": "contrasena-ficticia-larga",
        "confirmacion": "contrasena-ficticia-larga",
        **cambios,
        "csrf_token": csrf_actual(client),
    }
    assert client.post("/admin/usuarios", data=datos).status_code == 400
    assert _contar(app, Usuario) == 1


def test_login_con_correo_sin_formato_mensaje_generico(app, residente):
    client = app.test_client()
    token = token_csrf(client.get("/login").get_data(as_text=True))
    respuesta = client.post(
        "/login", data={"correo": "no-es-un-correo", "contrasena": "x", "csrf_token": token}
    )
    assert respuesta.status_code == 200
    assert "Correo o contraseña incorrectos." in respuesta.get_data(as_text=True)


# ------------------------------------------------------------ inyección en filtros y page (T-07)


def test_filtro_estado_con_inyeccion_se_ignora(app, residente, residente_b):
    crear_reporte(app, CORREO_RESIDENTE, titulo="Mi fuga")
    crear_reporte(app, CORREO_RESIDENTE_B, titulo="Fuga ajena")
    client = cliente_con_sesion(app, residente)
    for parametro in ("estado", "categoria"):
        respuesta = client.get("/reportes", query_string={parametro: INYECCION})
        html = respuesta.get_data(as_text=True)
        assert respuesta.status_code == 200
        assert "Mi fuga" in html  # el filtro desconocido se ignora
        assert "Fuga ajena" not in html  # y nunca amplía a reportes de otros


@pytest.mark.parametrize("pagina", ["-1", "0", "abc", "1.5", "99999999999999999999", "%27%20OR%201=1"])
def test_page_invalida_no_da_error(app, admin, residente, pagina):
    crear_reporte(app, CORREO_RESIDENTE, titulo="Reporte visible")
    client = cliente_con_sesion(app, admin)
    for ruta in ("/admin/reportes", "/admin/usuarios"):
        respuesta = client.get(f"{ruta}?page={pagina}")
        assert respuesta.status_code == 200, (ruta, pagina)
    # Un valor inválido vuelve a la página 1.
    assert "Reporte visible" in client.get(f"/admin/reportes?page={pagina}").get_data(as_text=True)


# ------------------------------------------------------------ XSS (T-08 / H-05)


def test_xss_en_descripcion_y_comentario_se_muestra_escapado(app, admin, residente):
    client = cliente_con_sesion(app, residente)
    datos = {**DATOS_REPORTE, "descripcion": f"Prueba {XSS} ficticia", "csrf_token": csrf_actual(client)}
    respuesta = client.post("/reportes/nuevo", data=datos)
    assert respuesta.status_code == 302
    ruta_residente = respuesta.headers["Location"]
    with app.app_context():
        reporte = db.session.scalars(db.select(Reporte)).one()
        id_r = reporte.id
        assert XSS in reporte.descripcion  # se guarda tal cual (no se "limpia" al guardar)
    client.post(f"/reportes/{id_r}/comentarios", data={"texto": XSS, "csrf_token": csrf_actual(client)})
    assert _contar(app, Comentario) == 1

    admin_client = cliente_con_sesion(app, admin)
    for html in (
        client.get(ruta_residente).get_data(as_text=True),
        admin_client.get(f"/admin/reportes/{id_r}").get_data(as_text=True),
    ):
        assert XSS not in html
        assert html.count("&lt;script&gt;alert(1)&lt;/script&gt;") == 2  # descripción + comentario


def test_autoescape_activo_en_plantillas(app):
    assert app.select_jinja_autoescape("reportes/detalle.html") is True


# ------------------------------------------------------------ límites (T-21)


def test_reporte_numero_11_en_la_misma_hora_429(app, residente, residente_b):
    client = cliente_con_sesion(app, residente)
    token = csrf_actual(client)
    for _ in range(10):
        assert client.post("/reportes/nuevo", data={**DATOS_REPORTE, "csrf_token": token}).status_code == 302
    respuesta = client.post("/reportes/nuevo", data={**DATOS_REPORTE, "csrf_token": token})
    assert respuesta.status_code == 429
    _es_pagina_generica(respuesta, "Demasiadas solicitudes")
    assert _contar(app, Reporte) == 10

    # La clave es el usuario, no la IP: otro residente desde la misma IP no está bloqueado.
    client_b = cliente_con_sesion(app, residente_b)
    datos_b = {**DATOS_REPORTE, "csrf_token": csrf_actual(client_b)}
    assert client_b.post("/reportes/nuevo", data=datos_b).status_code == 302


def test_sexto_comentario_en_un_minuto_429(app, residente):
    id_r = crear_reporte(app, CORREO_RESIDENTE)
    client = cliente_con_sesion(app, residente)
    token = csrf_actual(client)
    for i in range(5):
        r = client.post(f"/reportes/{id_r}/comentarios", data={"texto": f"Comentario {i}", "csrf_token": token})
        assert r.status_code == 302
    r = client.post(f"/reportes/{id_r}/comentarios", data={"texto": "Uno más", "csrf_token": token})
    assert r.status_code == 429
    assert _contar(app, Comentario) == 5


def test_cuerpo_mayor_a_16_kb_413(app, residente):
    client = cliente_con_sesion(app, residente)
    datos = {**DATOS_REPORTE, "descripcion": "x" * (17 * 1024), "csrf_token": csrf_actual(client)}
    respuesta = client.post("/reportes/nuevo", data=datos)
    assert respuesta.status_code == 413
    _es_pagina_generica(respuesta, "Solicitud demasiado grande")
    assert _contar(app, Reporte) == 0


# ------------------------------------------------------------ redirecciones


@pytest.mark.parametrize("destino", ["//sitio-externo.example", "https://sitio-externo.example/"])
def test_next_externo_no_redirige_fuera(app, residente, destino):
    client = app.test_client()
    ruta = f"/login?next={destino}"
    token = token_csrf(client.get(ruta).get_data(as_text=True))
    correo, contrasena = residente
    respuesta = client.post(ruta, data={"correo": correo, "contrasena": contrasena, "csrf_token": token})
    assert respuesta.status_code == 302
    assert respuesta.headers["Location"] == "/"
    assert "sitio-externo" not in respuesta.headers["Location"]


# ------------------------------------------------------------ búsqueda ?q= (T-07, A05)


@pytest.fixture
def reportes_busqueda(app, residente, residente_b):
    crear_reporte(app, CORREO_RESIDENTE, titulo="Fuga en la cocina")
    crear_reporte(app, CORREO_RESIDENTE, titulo="Ruido en el piso 3")
    crear_reporte(app, CORREO_RESIDENTE_B, titulo="Fuga en el garaje")


def test_busqueda_del_residente_solo_en_sus_reportes(app, residente, reportes_busqueda):
    client = cliente_con_sesion(app, residente)
    html = client.get("/reportes?q=fuga").get_data(as_text=True)
    assert "Fuga en la cocina" in html
    assert "Ruido en el piso 3" not in html
    assert "Fuga en el garaje" not in html  # coincide con q, pero es ajeno


def test_busqueda_del_admin_en_todos(app, admin, reportes_busqueda):
    client = cliente_con_sesion(app, admin)
    html = client.get("/admin/reportes?q=FUGA").get_data(as_text=True)
    assert "Fuga en la cocina" in html and "Fuga en el garaje" in html
    assert "Ruido en el piso 3" not in html


@pytest.mark.parametrize("ruta", ["/reportes", "/admin/reportes"])
def test_busqueda_con_inyeccion_sin_error_ni_ajenos(app, residente, admin, reportes_busqueda, ruta):
    client = cliente_con_sesion(app, admin if ruta.startswith("/admin") else residente)
    respuesta = client.get(ruta, query_string={"q": INYECCION})
    assert respuesta.status_code == 200
    html = respuesta.get_data(as_text=True)
    assert "Fuga" not in html and "Ruido en el piso 3" not in html


@pytest.mark.parametrize("q", ["%", "_", "%%", "\\"])
def test_comodines_no_devuelven_todo(app, admin, reportes_busqueda, q):
    client = cliente_con_sesion(app, admin)
    respuesta = client.get("/admin/reportes", query_string={"q": q})
    assert respuesta.status_code == 200
    assert "No hay reportes." in respuesta.get_data(as_text=True)


def test_comodin_literal_si_se_encuentra(app, admin, residente):
    crear_reporte(app, CORREO_RESIDENTE, titulo="Puerta 100% rota")
    crear_reporte(app, CORREO_RESIDENTE, titulo="Puerta 1000 rota")
    client = cliente_con_sesion(app, admin)
    html = client.get("/admin/reportes", query_string={"q": "100%"}).get_data(as_text=True)
    assert "Puerta 100% rota" in html and "Puerta 1000 rota" not in html


def test_q_de_101_caracteres_sin_error(app, residente, reportes_busqueda):
    client = cliente_con_sesion(app, residente)
    respuesta = client.get("/reportes", query_string={"q": "a" * 101})
    assert respuesta.status_code == 200
    html = respuesta.get_data(as_text=True)
    assert 'value="' + "a" * 100 + '"' in html  # se recorta a 100
    assert "a" * 101 not in html


def test_q_se_conserva_en_la_paginacion(app, admin, residente):
    for i in range(25):
        crear_reporte(app, CORREO_RESIDENTE, titulo=f"Fuga numero {i:02d}")
    crear_reporte(app, CORREO_RESIDENTE, titulo="Ruido aislado")
    client = cliente_con_sesion(app, admin)
    html = client.get("/admin/reportes?q=fuga").get_data(as_text=True)
    assert "q=fuga" in html  # el enlace "Siguiente" lleva la búsqueda
    pagina2 = client.get("/admin/reportes?q=fuga&page=2").get_data(as_text=True)
    assert pagina2.count("Fuga numero") == 5 and "Ruido aislado" not in pagina2
