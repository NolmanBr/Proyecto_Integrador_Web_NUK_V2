"""Blueprint de administración (/admin): bandeja de reportes, estados, comentarios y usuarios."""
from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from .decorators import rol_requerido, verificar_rol
from .extensions import clave_usuario, db, limiter
from .filtros import POR_PAGINA, filtros_validos, pagina_valida, paginar_reportes
from .formularios import (
    ETIQUETAS_CATEGORIA,
    ETIQUETAS_ESTADO,
    AccionForm,
    CambioEstadoForm,
    ComentarioForm,
    UsuarioForm,
)
from .models import Comentario, HistorialEstado, Reporte, Usuario, transicion_valida
from .logging_seguridad import registrar
from .seguridad import ContrasenaInvalida, hash_password

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.before_request
def solo_administradores():
    # H-02 / T-24 (CWE-862): TODO /admin/* exige rol admin antes de llegar a cualquier vista.
    # Un residente recibe 403; sin sesión, redirección a /login. Cada ruta repite el
    # decorador por defensa en profundidad (si alguien mueve una vista, sigue protegida).
    return verificar_rol("admin")


# ---------------------------------------------------------------- reportes


@bp.route("/reportes", methods=["GET"])
@login_required
@rol_requerido("admin")
def reportes():
    filtros = filtros_validos()
    pagina = paginar_reportes(db.select(Reporte), filtros)
    return render_template(
        "admin/reportes.html",
        pagina=pagina,
        filtros=filtros,
        categorias=ETIQUETAS_CATEGORIA,
        estados=ETIQUETAS_ESTADO,
    )


@bp.route("/reportes/<int:reporte_id>", methods=["GET"])
@login_required
@rol_requerido("admin")
def detalle(reporte_id: int):
    reporte = db.get_or_404(Reporte, reporte_id)
    return _render_detalle(reporte)


@bp.route("/reportes/<int:reporte_id>/estado", methods=["POST"])
@login_required
@rol_requerido("admin")
def cambiar_estado(reporte_id: int):
    reporte = db.get_or_404(Reporte, reporte_id)
    form = CambioEstadoForm()
    if not form.validate_on_submit():
        return _render_detalle(reporte, form_estado=form), 400

    nuevo = form.estado.data
    anterior = reporte.estado
    # T-05: solo abierto → en_proceso → cerrado; cerrado es final.
    if not transicion_valida(reporte.estado, nuevo):
        flash("Cambio de estado no permitido.", "error")
        return _render_detalle(reporte, form_estado=form), 400
    # Al cerrar, la solución es obligatoria.
    if nuevo == "cerrado" and not form.solucion.data:
        flash("Para cerrar el reporte debes registrar la solución.", "error")
        return _render_detalle(reporte, form_estado=form), 400

    # T-13 (Repudio): el cambio y su fila de historial van en la MISMA transacción.
    # El autor del cambio sale de current_user, nunca del formulario.
    db.session.add(
        HistorialEstado(
            reporte_id=reporte.id,
            usuario_id=current_user.id,
            estado_anterior=reporte.estado,
            estado_nuevo=nuevo,
        )
    )
    reporte.estado = nuevo
    if nuevo == "cerrado":
        reporte.solucion = form.solucion.data
    try:
        db.session.commit()
    except Exception:
        # T-13 / T-27 (fallo cerrado): si no se puede guardar el historial, tampoco se guarda
        # el cambio de estado. Se revierte todo y el error se propaga (nunca except: pass).
        db.session.rollback()
        raise
    # H-10 / T-13: además del historial en BD, queda el evento en el log del servicio.
    registrar("cambio_estado", "exito", reporte_id=reporte.id,
              estado_anterior=anterior, estado_nuevo=nuevo)
    flash("Estado actualizado.", "info")
    return redirect(url_for("admin.detalle", reporte_id=reporte.id))


@bp.route("/reportes/<int:reporte_id>/comentarios", methods=["POST"])
# T-21 (DoS): 10 comentarios por minuto por administrador. Más alto que el del residente porque
# el admin atiende muchos reportes seguidos; sin tope por hora para no frenar su trabajo, pero
# sí corta un script con su sesión (como mucho 600 filas por hora en vez de miles por minuto).
@limiter.limit("10 per minute", key_func=clave_usuario, methods=["POST"])
@login_required
@rol_requerido("admin")
def comentar(reporte_id: int):
    reporte = db.get_or_404(Reporte, reporte_id)
    form = ComentarioForm()
    if not form.validate_on_submit():
        return _render_detalle(reporte, form_comentario=form), 400
    # T-14 / T-06: autor desde current_user, nunca desde el formulario.
    db.session.add(Comentario(reporte_id=reporte.id, usuario_id=current_user.id, texto=form.texto.data))
    db.session.commit()
    registrar("comentario_creado", "exito", reporte_id=reporte.id)  # T-14 (sin el texto)
    flash("Comentario agregado.", "info")
    return redirect(url_for("admin.detalle", reporte_id=reporte.id))


def _render_detalle(reporte, form_estado=None, form_comentario=None):
    comentarios = reporte.comentarios.order_by(Comentario.creado_en, Comentario.id).all()
    return render_template(
        "admin/detalle.html",
        reporte=reporte,
        comentarios=comentarios,
        historial=reporte.historial.all(),
        form_estado=form_estado or CambioEstadoForm(),
        form_comentario=form_comentario or ComentarioForm(),
        categorias=ETIQUETAS_CATEGORIA,
        estados=ETIQUETAS_ESTADO,
    )


# ---------------------------------------------------------------- usuarios


@bp.route("/usuarios", methods=["GET", "POST"])
@login_required
@rol_requerido("admin")
def usuarios():
    form = UsuarioForm()
    estado_http = 200
    if request.method == "POST":
        if form.validate_on_submit() and _crear_usuario(form):
            return redirect(url_for("admin.usuarios"))
        estado_http = 400
    return _render_usuarios(form), estado_http


def _crear_usuario(form: UsuarioForm) -> bool:
    correo = form.correo.data.lower()
    existe = db.session.scalar(
        db.select(Usuario).filter_by(correo=correo)  # T-07: ORM con parámetro ligado
    )
    if existe is not None:
        form.correo.errors.append("Ya existe un usuario con ese correo.")
        return False
    try:
        password_hash = hash_password(form.contrasena.data)  # T-01: Argon2id, mínimo 12
    except ContrasenaInvalida as error:
        form.contrasena.errors.append(str(error))
        return False
    usuario = Usuario(
        correo=correo,
        nombre=form.nombre.data,
        apartamento=form.apartamento.data,
        telefono=form.telefono.data or None,
        rol=form.rol.data,  # T-25: ya validado contra la lista blanca ROLES
        password_hash=password_hash,
    )
    db.session.add(usuario)
    db.session.commit()
    # H-10 / T-15: quién creó a quién (ids, nunca correo, teléfono ni contraseña).
    registrar("usuario_creado", "exito", objetivo_id=usuario.id, rol=usuario.rol)
    flash(f"Usuario {usuario.correo} creado.", "info")
    return True


@bp.route("/usuarios/<int:usuario_id>/desactivar", methods=["POST"])
@login_required
@rol_requerido("admin")
def desactivar_usuario(usuario_id: int):
    form = AccionForm()
    if not form.validate_on_submit():
        return redirect(url_for("admin.usuarios"))
    usuario = db.get_or_404(Usuario, usuario_id)

    # T-23: el admin no puede desactivarse a sí mismo (evita dejarse fuera por error).
    if usuario.id == current_user.id:
        flash("No puedes desactivar tu propia cuenta.", "error")
        return _render_usuarios(UsuarioForm(formdata=None)), 400

    # T-23: nunca dejar el sistema sin administradores activos.
    if usuario.rol == "admin" and usuario.activo:
        otros_admins = db.session.scalar(
            db.select(db.func.count(Usuario.id)).where(
                Usuario.rol == "admin", Usuario.activo.is_(True), Usuario.id != usuario.id
            )
        )
        if otros_admins == 0:
            flash("No se puede dejar el sistema sin administradores activos.", "error")
            return _render_usuarios(UsuarioForm(formdata=None)), 400

    # T-25: con activo=False el user_loader devuelve None, así que la sesión que el usuario
    # tenga abierta deja de ser válida en su siguiente petición, y el login lo rechaza.
    usuario.activo = False
    db.session.commit()
    registrar("usuario_desactivado", "exito", objetivo_id=usuario.id)  # H-10 / T-15
    flash(f"Usuario {usuario.correo} desactivado.", "info")
    return redirect(url_for("admin.usuarios"))


def _render_usuarios(form: UsuarioForm):
    lista = db.paginate(
        db.select(Usuario).order_by(Usuario.id),
        page=pagina_valida(),  # T-22: ?page= entero de 1 a 1000
        per_page=POR_PAGINA,
        max_per_page=POR_PAGINA,
        error_out=False,
    )
    return render_template(
        "admin/usuarios.html", form=form, pagina=lista, form_accion=AccionForm()
    )
