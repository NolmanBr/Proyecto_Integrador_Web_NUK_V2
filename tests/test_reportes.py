"""Pruebas de reportes, estados y administración de usuarios. Check 3, sesión B."""
from app.extensions import db
from app.models import Comentario, Reporte, Usuario

from .conftest import (
    CORREO_ADMIN,
    CORREO_RESIDENTE,
    CORREO_RESIDENTE_B,
    cliente_con_sesion,
    crear_reporte,
    csrf_actual,
    id_de_usuario,
    obtener_reporte,
)

DATOS_REPORTE = {
    "titulo": "Luz del pasillo dañada",
    "categoria": "electricidad",
    "descripcion": "La luz del pasillo del piso 4 no enciende desde ayer.",
}


def _reportes_en_bd(app):
    with app.app_context():
        return db.session.scalars(db.select(Reporte)).all()


# ------------------------------------------------------------ crear reporte


def test_residente_crea_reporte(app, residente):
    client = cliente_con_sesion(app, residente)
    respuesta = client.post("/reportes/nuevo", data={**DATOS_REPORTE, "csrf_token": csrf_actual(client)})
    assert respuesta.status_code == 302

    (reporte,) = _reportes_en_bd(app)
    assert reporte.usuario_id == id_de_usuario(app, CORREO_RESIDENTE)
    assert reporte.estado == "abierto"
    assert DATOS_REPORTE["titulo"] in client.get(respuesta.headers["Location"]).get_data(as_text=True)


def test_usuario_id_de_otro_en_el_formulario_no_cambia_el_autor(app, residente, residente_b):
    client = cliente_con_sesion(app, residente)
    id_b = id_de_usuario(app, CORREO_RESIDENTE_B)
    datos = {
        **DATOS_REPORTE,
        "usuario_id": str(id_b),        # intento de suplantar al autor
        "estado": "cerrado",            # el residente no puede fijar el estado
        "solucion": "Ya está resuelto",  # ni la solución
        "csrf_token": csrf_actual(client),
    }
    assert client.post("/reportes/nuevo", data=datos).status_code == 302

    (reporte,) = _reportes_en_bd(app)
    assert reporte.usuario_id == id_de_usuario(app, CORREO_RESIDENTE)
    assert reporte.usuario_id != id_b
    assert reporte.estado == "abierto"
    assert reporte.solucion is None


def test_validacion_de_longitudes_y_categoria(app, residente):
    client = cliente_con_sesion(app, residente)
    token = csrf_actual(client)
    invalidos = [
        {**DATOS_REPORTE, "titulo": "Hola"},             # < 5
        {**DATOS_REPORTE, "titulo": "x" * 121},          # > 120
        {**DATOS_REPORTE, "descripcion": "corta"},       # < 10
        {**DATOS_REPORTE, "descripcion": "x" * 2001},    # > 2000
        {**DATOS_REPORTE, "categoria": "jardineria"},    # fuera de la lista cerrada
    ]
    for datos in invalidos:
        respuesta = client.post("/reportes/nuevo", data={**datos, "csrf_token": token})
        assert respuesta.status_code == 200, datos  # se vuelve a mostrar el formulario
    assert _reportes_en_bd(app) == []


def test_residente_comenta_su_reporte_con_autor_de_la_sesion(app, residente, residente_b):
    id_propio = crear_reporte(app, CORREO_RESIDENTE)
    client = cliente_con_sesion(app, residente)
    respuesta = client.post(
        f"/reportes/{id_propio}/comentarios",
        data={
            "texto": "¿Hay fecha para la visita?",
            "usuario_id": str(id_de_usuario(app, CORREO_RESIDENTE_B)),
            "csrf_token": csrf_actual(client),
        },
    )
    assert respuesta.status_code == 302
    with app.app_context():
        (comentario,) = db.session.scalars(db.select(Comentario)).all()
        assert comentario.usuario_id == id_de_usuario(app, CORREO_RESIDENTE)
    assert "¿Hay fecha para la visita?" in client.get(f"/reportes/{id_propio}").get_data(as_text=True)


def test_comentario_vacio_o_largo_rechazado(app, residente):
    id_propio = crear_reporte(app, CORREO_RESIDENTE)
    client = cliente_con_sesion(app, residente)
    token = csrf_actual(client)
    for texto in ["", "   ", "x" * 1001]:
        r = client.post(f"/reportes/{id_propio}/comentarios", data={"texto": texto, "csrf_token": token})
        assert r.status_code == 400
    with app.app_context():
        assert db.session.scalars(db.select(db.func.count(Comentario.id))).one() == 0


# ------------------------------------------------------------ listas y filtros


def test_filtros_del_residente_y_valor_desconocido_ignorado(app, residente, residente_b):
    crear_reporte(app, CORREO_RESIDENTE, titulo="Mi fuga", categoria="plomeria")
    crear_reporte(app, CORREO_RESIDENTE, titulo="Mi ruido", categoria="ruido")
    crear_reporte(app, CORREO_RESIDENTE_B, titulo="Fuga ajena", categoria="plomeria")
    client = cliente_con_sesion(app, residente)

    html = client.get("/reportes?categoria=plomeria").get_data(as_text=True)
    assert "Mi fuga" in html and "Mi ruido" not in html and "Fuga ajena" not in html

    html = client.get("/reportes?categoria=desconocida&estado=x").get_data(as_text=True)
    assert "Mi fuga" in html and "Mi ruido" in html and "Fuga ajena" not in html


def test_bandeja_admin_ve_todos_y_filtra(app, admin, residente, residente_b):
    crear_reporte(app, CORREO_RESIDENTE, titulo="Reporte de A", categoria="ruido")
    crear_reporte(app, CORREO_RESIDENTE_B, titulo="Reporte de B", estado="en_proceso")
    client = cliente_con_sesion(app, admin)

    html = client.get("/admin/reportes").get_data(as_text=True)
    assert "Reporte de A" in html and "Reporte de B" in html

    html = client.get("/admin/reportes?estado=en_proceso").get_data(as_text=True)
    assert "Reporte de B" in html and "Reporte de A" not in html

    html = client.get("/admin/reportes?categoria=ruido").get_data(as_text=True)
    assert "Reporte de A" in html and "Reporte de B" not in html


def test_paginacion_de_20(app, admin, residente):
    for i in range(25):
        crear_reporte(app, CORREO_RESIDENTE, titulo=f"Reporte numero {i:02d}")
    client = cliente_con_sesion(app, admin)

    pagina1 = client.get("/admin/reportes").get_data(as_text=True)
    pagina2 = client.get("/admin/reportes?page=2").get_data(as_text=True)
    assert pagina1.count("Reporte numero") == 20
    assert pagina2.count("Reporte numero") == 5
    assert "Página 1 de 2" in pagina1
    # Página fuera de rango o inválida: sin error.
    assert client.get("/admin/reportes?page=99").status_code == 200
    assert client.get("/admin/reportes?page=abc").status_code == 200


# ------------------------------------------------------------ estados


def _cambiar_estado(client, reporte_id, estado, solucion=""):
    return client.post(
        f"/admin/reportes/{reporte_id}/estado",
        data={"estado": estado, "solucion": solucion, "csrf_token": csrf_actual(client)},
    )


def test_flujo_completo_abierto_en_proceso_cerrado(app, admin, residente):
    id_r = crear_reporte(app, CORREO_RESIDENTE)
    client = cliente_con_sesion(app, admin)

    assert _cambiar_estado(client, id_r, "en_proceso").status_code == 302
    assert obtener_reporte(app, id_r).estado == "en_proceso"

    r = client.post(
        f"/admin/reportes/{id_r}/comentarios",
        data={"texto": "El técnico irá el lunes.", "csrf_token": csrf_actual(client)},
    )
    assert r.status_code == 302

    assert _cambiar_estado(client, id_r, "cerrado", "Se cambió el empaque.").status_code == 302
    reporte = obtener_reporte(app, id_r)
    assert reporte.estado == "cerrado"
    assert reporte.solucion == "Se cambió el empaque."

    html = cliente_con_sesion(app, residente).get(f"/reportes/{id_r}").get_data(as_text=True)
    assert "El técnico irá el lunes." in html and "Se cambió el empaque." in html


def test_transicion_invalida_cerrado_a_abierto(app, admin, residente):
    id_r = crear_reporte(app, CORREO_RESIDENTE, estado="cerrado")
    client = cliente_con_sesion(app, admin)
    for estado in ["abierto", "en_proceso", "cerrado"]:
        assert _cambiar_estado(client, id_r, estado, "Otra solución").status_code == 400
    reporte = obtener_reporte(app, id_r)
    assert reporte.estado == "cerrado"
    assert reporte.solucion == "Solución ficticia."


def test_transicion_invalida_abierto_a_cerrado_directo(app, admin, residente):
    id_r = crear_reporte(app, CORREO_RESIDENTE)
    client = cliente_con_sesion(app, admin)
    assert _cambiar_estado(client, id_r, "cerrado", "Arreglado").status_code == 400
    assert obtener_reporte(app, id_r).estado == "abierto"


def test_cerrar_sin_solucion_rechazado(app, admin, residente):
    id_r = crear_reporte(app, CORREO_RESIDENTE, estado="en_proceso")
    client = cliente_con_sesion(app, admin)
    for solucion in ["", "    "]:
        assert _cambiar_estado(client, id_r, "cerrado", solucion).status_code == 400
    reporte = obtener_reporte(app, id_r)
    assert reporte.estado == "en_proceso"
    assert reporte.solucion is None


def test_admin_404_en_reporte_inexistente(app, admin):
    client = cliente_con_sesion(app, admin)
    assert client.get("/admin/reportes/999999").status_code == 404
    assert _cambiar_estado(client, 999999, "en_proceso").status_code == 404


# ------------------------------------------------------------ usuarios


def _datos_usuario(**cambios):
    clave = "clave-ficticia-larga-123"
    datos = {"correo": "nuevo@example.com", "nombre": "Luis Prueba", "apartamento": "2A",
             "telefono": "", "rol": "residente", "contrasena": clave, "confirmacion": clave}
    datos.update(cambios)
    return datos


def test_admin_crea_usuario(app, admin):
    client = cliente_con_sesion(app, admin)
    r = client.post("/admin/usuarios", data={**_datos_usuario(), "csrf_token": csrf_actual(client)})
    assert r.status_code == 302
    with app.app_context():
        usuario = db.session.scalars(db.select(Usuario).filter_by(correo="nuevo@example.com")).one()
        assert usuario.rol == "residente"
        assert usuario.password_hash.startswith("$argon2id$")


def test_crear_usuario_rechaza_rol_contrasena_corta_y_duplicado(app, admin):
    client = cliente_con_sesion(app, admin)
    token = csrf_actual(client)
    invalidos = [
        _datos_usuario(rol="superadmin"),                         # fuera de la lista blanca
        _datos_usuario(contrasena="corta123", confirmacion="corta123"),  # < 12
        _datos_usuario(confirmacion="otra-clave-distinta-1"),      # no coincide
        _datos_usuario(correo=CORREO_ADMIN),                       # duplicado
        _datos_usuario(correo="sin-arroba"),                       # formato
    ]
    for datos in invalidos:
        assert client.post("/admin/usuarios", data={**datos, "csrf_token": token}).status_code == 400, datos
    with app.app_context():
        assert db.session.scalars(db.select(db.func.count(Usuario.id))).one() == 1
