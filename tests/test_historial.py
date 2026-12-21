"""Pruebas de la tabla historial_estado (T-13, repudio). Check 3, sesión B."""
import pytest
from sqlalchemy.exc import IntegrityError

import app.admin as modulo_admin
from app.extensions import db
from app.models import HistorialEstado, HistorialInmutable

from .conftest import (
    CORREO_RESIDENTE,
    cliente_con_sesion,
    crear_reporte,
    crear_usuario,
    csrf_actual,
    id_de_usuario,
    obtener_reporte,
)


def _cambiar_estado(client, reporte_id, estado, solucion=""):
    return client.post(
        f"/admin/reportes/{reporte_id}/estado",
        data={"estado": estado, "solucion": solucion, "csrf_token": csrf_actual(client)},
    )


def _historial(app, reporte_id):
    with app.app_context():
        filas = db.session.scalars(
            db.select(HistorialEstado).filter_by(reporte_id=reporte_id).order_by(HistorialEstado.id)
        ).all()
        return [(f.usuario_id, f.estado_anterior, f.estado_nuevo, f.creado_en) for f in filas]


def _total_historial(app):
    with app.app_context():
        return db.session.scalars(db.select(db.func.count(HistorialEstado.id))).one()


def test_cambio_de_estado_crea_fila_con_el_admin_correcto(app, admin, residente):
    # Dos administradores: la fila debe registrar al que hizo el cambio, no a otro.
    correo_admin2, clave_admin2 = crear_usuario(app, correo="admin2@example.com", rol="admin")
    id_r = crear_reporte(app, CORREO_RESIDENTE)

    client_admin2 = cliente_con_sesion(app, (correo_admin2, clave_admin2))
    assert _cambiar_estado(client_admin2, id_r, "en_proceso").status_code == 302

    client_admin1 = cliente_con_sesion(app, admin)
    assert _cambiar_estado(client_admin1, id_r, "cerrado", "Se reparó la tubería.").status_code == 302

    filas = _historial(app, id_r)
    assert [(u, a, n) for u, a, n, _ in filas] == [
        (id_de_usuario(app, correo_admin2), "abierto", "en_proceso"),
        (id_de_usuario(app, admin[0]), "en_proceso", "cerrado"),
    ]
    assert all(fecha is not None for *_, fecha in filas)  # fecha del servidor


def test_usuario_id_en_el_formulario_no_cambia_el_autor_del_historial(app, admin, residente):
    id_r = crear_reporte(app, CORREO_RESIDENTE)
    client = cliente_con_sesion(app, admin)
    client.post(
        f"/admin/reportes/{id_r}/estado",
        data={"estado": "en_proceso", "usuario_id": str(id_de_usuario(app, CORREO_RESIDENTE)),
              "csrf_token": csrf_actual(client)},
    )
    ((usuario_id, *_),) = _historial(app, id_r)
    assert usuario_id == id_de_usuario(app, admin[0])


def test_transicion_invalida_no_crea_fila(app, admin, residente):
    id_cerrado = crear_reporte(app, CORREO_RESIDENTE, estado="cerrado")
    id_abierto = crear_reporte(app, CORREO_RESIDENTE)
    id_en_proceso = crear_reporte(app, CORREO_RESIDENTE, estado="en_proceso")
    client = cliente_con_sesion(app, admin)

    assert _cambiar_estado(client, id_cerrado, "en_proceso").status_code == 400      # cerrado es final
    assert _cambiar_estado(client, id_abierto, "cerrado", "Listo").status_code == 400  # salto
    assert _cambiar_estado(client, id_en_proceso, "cerrado", "").status_code == 400    # sin solución
    assert _total_historial(app) == 0


def test_residente_no_puede_escribir_en_el_historial(app, residente):
    id_propio = crear_reporte(app, CORREO_RESIDENTE)
    client = cliente_con_sesion(app, residente)
    token = csrf_actual(client)

    # Ruta de admin → 403; ninguna ruta de residente acepta cambios de estado.
    r_admin = client.post(f"/admin/reportes/{id_propio}/estado",
                          data={"estado": "en_proceso", "csrf_token": token})
    r_comentario = client.post(f"/reportes/{id_propio}/comentarios",
                               data={"texto": "Hola", "estado": "cerrado", "csrf_token": token})
    r_inexistente = client.post(f"/reportes/{id_propio}/historial",
                                data={"estado_nuevo": "cerrado", "csrf_token": token})

    assert r_admin.status_code == 403
    assert r_comentario.status_code == 302  # el comentario se guarda; "estado" se ignora
    assert r_inexistente.status_code == 404  # no existe ninguna ruta que escriba el historial
    assert obtener_reporte(app, id_propio).estado == "abierto"
    assert _total_historial(app) == 0


def test_fallo_al_guardar_historial_no_cambia_el_estado(app, admin, residente, monkeypatch):
    # Fallo cerrado (T-13 / T-27): se fuerza un error de BD al insertar el historial
    # (usuario_id nulo viola NOT NULL) y el cambio de estado debe revertirse.
    id_r = crear_reporte(app, CORREO_RESIDENTE)
    original = modulo_admin.HistorialEstado

    def historial_roto(**kwargs):
        return original(**{**kwargs, "usuario_id": None})

    monkeypatch.setattr(modulo_admin, "HistorialEstado", historial_roto)
    client = cliente_con_sesion(app, admin)

    with pytest.raises(IntegrityError):
        _cambiar_estado(client, id_r, "en_proceso")

    assert obtener_reporte(app, id_r).estado == "abierto"
    assert _total_historial(app) == 0


def test_historial_es_de_solo_insercion_en_el_orm(app, admin, residente):
    id_r = crear_reporte(app, CORREO_RESIDENTE)
    _cambiar_estado(cliente_con_sesion(app, admin), id_r, "en_proceso")

    with app.app_context():
        fila = db.session.scalars(db.select(HistorialEstado)).one()
        fila.estado_nuevo = "cerrado"
        with pytest.raises(HistorialInmutable):
            db.session.commit()
        db.session.rollback()

        fila = db.session.scalars(db.select(HistorialEstado)).one()
        db.session.delete(fila)
        with pytest.raises(HistorialInmutable):
            db.session.commit()
        db.session.rollback()

    assert [(a, n) for _, a, n, _ in _historial(app, id_r)] == [("abierto", "en_proceso")]


def test_detalle_muestra_el_historial_a_admin_y_residente(app, admin, residente):
    id_r = crear_reporte(app, CORREO_RESIDENTE)
    client_admin = cliente_con_sesion(app, admin)
    _cambiar_estado(client_admin, id_r, "en_proceso")

    for client, ruta in [(client_admin, f"/admin/reportes/{id_r}"),
                         (cliente_con_sesion(app, residente), f"/reportes/{id_r}")]:
        html = client.get(ruta).get_data(as_text=True)
        assert "Historial de estado" in html
        assert "Abierto → En proceso" in html
        assert "Admin Prueba" in html  # quién hizo el cambio
