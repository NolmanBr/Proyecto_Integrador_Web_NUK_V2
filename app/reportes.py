"""Blueprint de reportes del residente: crear, listar los suyos, ver detalle y comentar."""
from flask import Blueprint, abort, flash, redirect, render_template, url_for
from flask_login import current_user, login_required

from .decorators import rol_requerido, verificar_rol
from .extensions import clave_usuario, db, limiter
from .filtros import filtros_validos, paginar_reportes
from .formularios import ETIQUETAS_CATEGORIA, ETIQUETAS_ESTADO, ComentarioForm, ReporteForm
from .logging_seguridad import registrar
from .models import Comentario, Reporte

bp = Blueprint("reportes", __name__, url_prefix="/reportes")


@bp.before_request
def solo_residentes():
    # H-02 / T-05: todo el blueprint es del rol residente (el administrador no crea reportes
    # y usa /admin/reportes). Se revisa aquí y además en cada ruta (defensa en profundidad).
    return verificar_rol("residente")


def obtener_reporte_propio(reporte_id: int) -> Reporte:
    """Devuelve el reporte solo si pertenece al usuario actual; si no, 404.

    H-01 IDOR / T-16 (CWE-639): el id Y el dueño se filtran en la MISMA consulta.
    Se responde 404 (no 403) tanto si no existe como si es ajeno, para no revelar
    que el reporte de otro residente existe.
    """
    reporte = db.session.scalar(
        db.select(Reporte).filter_by(id=reporte_id, usuario_id=current_user.id)
    )
    if reporte is None:
        # H-10: posible intento de IDOR. Se registra el id pedido y el usuario; la respuesta
        # sigue siendo el mismo 404 genérico (no se consulta si el reporte existe para otro).
        registrar("recurso_no_encontrado_ajeno", "denegado", reporte_id=reporte_id)
        abort(404)
    return reporte


@bp.route("", methods=["GET"])
@login_required
@rol_requerido("residente")
def lista():
    # H-01: la consulta base SIEMPRE está restringida a los reportes del usuario actual;
    # los filtros de estado y categoría solo pueden reducir ese conjunto.
    filtros = filtros_validos()
    consulta = db.select(Reporte).filter_by(usuario_id=current_user.id)
    pagina = paginar_reportes(consulta, filtros)
    return render_template(
        "reportes/lista.html",
        pagina=pagina,
        filtros=filtros,
        categorias=ETIQUETAS_CATEGORIA,
        estados=ETIQUETAS_ESTADO,
    )


@bp.route("/nuevo", methods=["GET", "POST"])
# T-21 (DoS): máximo 10 reportes por hora por residente (clave = usuario, no IP). Cuenta cada
# POST, válido o no: un formulario inválido también consume CPU y no debe ser gratis.
@limiter.limit("10 per hour", key_func=clave_usuario, methods=["POST"])
@login_required
@rol_requerido("residente")
def nuevo():
    form = ReporteForm()
    if form.validate_on_submit():
        # T-06 / H-01: el autor sale de current_user, NUNCA del formulario. Se asigna campo
        # por campo (nada de **request.form): usuario_id, estado o solución enviados por el
        # cliente se ignoran. El estado inicial lo fija el modelo ("abierto").
        reporte = Reporte(
            usuario_id=current_user.id,
            titulo=form.titulo.data,
            categoria=form.categoria.data,
            descripcion=form.descripcion.data,
        )
        db.session.add(reporte)
        db.session.commit()
        registrar("reporte_creado", "exito", reporte_id=reporte.id)  # T-14 (sin el contenido)
        flash("Reporte creado.", "info")
        return redirect(url_for("reportes.detalle", reporte_id=reporte.id))
    return render_template("reportes/nuevo.html", form=form)


@bp.route("/<int:reporte_id>", methods=["GET"])
@login_required
@rol_requerido("residente")
def detalle(reporte_id: int):
    reporte = obtener_reporte_propio(reporte_id)  # H-01: 404 si no es suyo
    return _render_detalle(reporte, ComentarioForm())


@bp.route("/<int:reporte_id>/comentarios", methods=["POST"])
# T-21 (DoS): 5 comentarios por minuto y 30 por hora por residente. Una persona que conversa
# con la administración no escribe más de un mensaje cada 12 s; 5/min deja margen para
# correcciones rápidas y frena un script. 30/hora es el valor del modelo de amenazas (T-21).
@limiter.limit("5 per minute;30 per hour", key_func=clave_usuario, methods=["POST"])
@login_required
@rol_requerido("residente")
def comentar(reporte_id: int):
    # H-01: la misma verificación de dueño antes de comentar (404 si es ajeno).
    reporte = obtener_reporte_propio(reporte_id)
    form = ComentarioForm()
    if not form.validate_on_submit():
        return _render_detalle(reporte, form), 400
    # T-14 / T-06: autor desde current_user, nunca desde el formulario.
    db.session.add(Comentario(reporte_id=reporte.id, usuario_id=current_user.id, texto=form.texto.data))
    db.session.commit()
    registrar("comentario_creado", "exito", reporte_id=reporte.id)  # T-14 (sin el texto)
    flash("Comentario agregado.", "info")
    return redirect(url_for("reportes.detalle", reporte_id=reporte.id))


def _render_detalle(reporte: Reporte, form: ComentarioForm):
    comentarios = reporte.comentarios.order_by(Comentario.creado_en, Comentario.id).all()
    return render_template(
        "reportes/detalle.html",
        reporte=reporte,
        comentarios=comentarios,
        # Solo lectura: el residente ve el historial de SU reporte (ya verificado por
        # obtener_reporte_propio) pero ninguna de sus rutas escribe en él.
        historial=reporte.historial.all(),
        form=form,
        categorias=ETIQUETAS_CATEGORIA,
        estados=ETIQUETAS_ESTADO,
    )
