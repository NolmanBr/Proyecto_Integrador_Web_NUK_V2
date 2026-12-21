"""Pruebas de control de acceso por rol (H-02) y por objeto (H-01, IDOR). Check 3, sesión B."""
import pytest

from app.auth import MENSAJE_ERROR_LOGIN
from app.extensions import db
from app.models import Comentario, Usuario

from .conftest import (
    CORREO_ADMIN,
    CORREO_RESIDENTE,
    CORREO_RESIDENTE_B,
    cliente_con_sesion,
    crear_reporte,
    crear_usuario,
    csrf_actual,
    id_de_usuario,
    iniciar_sesion,
    obtener_reporte,
    token_csrf,
)


# ------------------------------------------------------------ H-01: IDOR (por objeto)


def test_residente_a_no_ve_el_reporte_de_b(app, residente, residente_b):
    id_b = crear_reporte(app, CORREO_RESIDENTE_B, titulo="Reporte privado de B")
    client_a = cliente_con_sesion(app, residente)

    respuesta = client_a.get(f"/reportes/{id_b}")
    assert respuesta.status_code == 404
    assert "Reporte privado de B" not in respuesta.get_data(as_text=True)


def test_ajeno_e_inexistente_responden_igual(app, residente, residente_b):
    # 404 en ambos casos: no se revela si el reporte de otro existe.
    id_b = crear_reporte(app, CORREO_RESIDENTE_B)
    client_a = cliente_con_sesion(app, residente)
    assert client_a.get(f"/reportes/{id_b}").status_code == 404
    assert client_a.get("/reportes/999999").status_code == 404


def test_residente_a_no_comenta_en_el_reporte_de_b(app, residente, residente_b):
    id_b = crear_reporte(app, CORREO_RESIDENTE_B)
    client_a = cliente_con_sesion(app, residente)

    respuesta = client_a.post(
        f"/reportes/{id_b}/comentarios",
        data={"texto": "Comentario intruso", "csrf_token": csrf_actual(client_a)},
    )
    assert respuesta.status_code == 404
    with app.app_context():
        assert db.session.scalars(db.select(db.func.count(Comentario.id))).one() == 0


def test_lista_del_residente_solo_muestra_los_suyos(app, residente, residente_b):
    crear_reporte(app, CORREO_RESIDENTE, titulo="Reporte de A")
    crear_reporte(app, CORREO_RESIDENTE_B, titulo="Reporte de B")
    html = cliente_con_sesion(app, residente).get("/reportes").get_data(as_text=True)
    assert "Reporte de A" in html
    assert "Reporte de B" not in html


# ------------------------------------------------------------ H-02: por rol


def test_residente_no_entra_a_la_bandeja_admin(app, residente):
    client = cliente_con_sesion(app, residente)
    assert client.get("/admin/reportes").status_code == 403
    assert client.get("/admin/usuarios").status_code == 403


def test_residente_no_cambia_estado_por_ruta_admin(app, residente):
    id_propio = crear_reporte(app, CORREO_RESIDENTE)
    client = cliente_con_sesion(app, residente)

    respuesta = client.post(
        f"/admin/reportes/{id_propio}/estado",
        data={"estado": "en_proceso", "csrf_token": csrf_actual(client)},
    )
    assert respuesta.status_code == 403
    assert obtener_reporte(app, id_propio).estado == "abierto"


def test_residente_no_crea_ni_desactiva_usuarios(app, residente, residente_b):
    client = cliente_con_sesion(app, residente)
    token = csrf_actual(client)
    id_b = id_de_usuario(app, CORREO_RESIDENTE_B)

    r_crear = client.post(
        "/admin/usuarios",
        data={"correo": "intruso@example.com", "nombre": "X", "apartamento": "1A",
              "rol": "admin", "contrasena": "x" * 16, "confirmacion": "x" * 16,
              "csrf_token": token},
    )
    r_desactivar = client.post(f"/admin/usuarios/{id_b}/desactivar", data={"csrf_token": token})

    assert r_crear.status_code == 403
    assert r_desactivar.status_code == 403
    with app.app_context():
        assert db.session.scalars(
            db.select(Usuario).filter_by(correo="intruso@example.com")
        ).one_or_none() is None
        assert db.session.get(Usuario, id_b).activo is True


def test_admin_no_usa_las_rutas_de_residente(app, admin):
    # Tabla de permisos del check 1: el administrador no crea reportes.
    client = cliente_con_sesion(app, admin)
    assert client.get("/reportes/nuevo").status_code == 403


RUTAS_GET = ["/", "/reportes", "/reportes/nuevo", "/reportes/1", "/admin/reportes",
             "/admin/reportes/1", "/admin/usuarios", "/ruta-que-no-existe"]
RUTAS_POST = ["/reportes/nuevo", "/reportes/1/comentarios", "/admin/reportes/1/estado",
              "/admin/reportes/1/comentarios", "/admin/usuarios", "/admin/usuarios/1/desactivar"]


@pytest.mark.parametrize("ruta", RUTAS_GET)
def test_sin_sesion_get_redirige_a_login(app, ruta):
    respuesta = app.test_client().get(ruta)
    assert respuesta.status_code == 302
    assert "/login" in respuesta.headers["Location"]


@pytest.mark.parametrize("ruta", RUTAS_POST)
def test_sin_sesion_post_redirige_a_login(app, ruta):
    client = app.test_client()
    # Con token CSRF válido, para comprobar que lo que frena es la falta de sesión.
    token = token_csrf(client.get("/login").get_data(as_text=True))
    respuesta = client.post(ruta, data={"csrf_token": token})
    assert respuesta.status_code == 302
    assert "/login" in respuesta.headers["Location"]


# ------------------------------------------------------------ usuarios


def test_admin_no_puede_desactivarse_a_si_mismo(app, admin):
    client = cliente_con_sesion(app, admin)
    id_admin = id_de_usuario(app, CORREO_ADMIN)

    respuesta = client.post(
        f"/admin/usuarios/{id_admin}/desactivar", data={"csrf_token": csrf_actual(client)}
    )
    assert respuesta.status_code == 400
    with app.app_context():
        assert db.session.get(Usuario, id_admin).activo is True
    assert client.get("/admin/reportes").status_code == 200  # sigue con sesión


def test_admin_puede_desactivar_a_otro_admin_si_queda_uno_activo(app, admin):
    # Al menos un administrador activo queda siempre: quien desactiva no puede ser el objetivo.
    correo_admin2, _ = crear_usuario(app, correo="admin2@example.com", rol="admin")
    client = cliente_con_sesion(app, admin)
    id_admin2 = id_de_usuario(app, correo_admin2)
    r = client.post(f"/admin/usuarios/{id_admin2}/desactivar", data={"csrf_token": csrf_actual(client)})
    assert r.status_code == 302  # con otro admin activo, sí se permite
    with app.app_context():
        activos = db.session.scalars(
            db.select(db.func.count(Usuario.id)).filter_by(rol="admin", activo=True)
        ).one()
        assert activos == 1


def test_usuario_desactivado_no_inicia_sesion(app, admin, residente_b):
    client_admin = cliente_con_sesion(app, admin)
    id_b = id_de_usuario(app, CORREO_RESIDENTE_B)
    client_admin.post(f"/admin/usuarios/{id_b}/desactivar", data={"csrf_token": csrf_actual(client_admin)})

    respuesta = iniciar_sesion(app.test_client(), *residente_b)
    assert respuesta.status_code == 200
    assert MENSAJE_ERROR_LOGIN in respuesta.get_data(as_text=True)


def test_sesion_activa_de_usuario_desactivado_deja_de_valer(app, admin, residente_b):
    client_b = cliente_con_sesion(app, residente_b)
    assert client_b.get("/reportes").status_code == 200

    client_admin = cliente_con_sesion(app, admin)
    id_b = id_de_usuario(app, CORREO_RESIDENTE_B)
    r = client_admin.post(f"/admin/usuarios/{id_b}/desactivar", data={"csrf_token": csrf_actual(client_admin)})
    assert r.status_code == 302

    respuesta = client_b.get("/reportes")
    assert respuesta.status_code == 302
    assert "/login" in respuesta.headers["Location"]
