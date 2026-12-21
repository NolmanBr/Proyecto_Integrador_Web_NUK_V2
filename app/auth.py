"""Blueprint de autenticación: inicio de sesión, cierre de sesión y pantalla de inicio."""
from datetime import timedelta

from flask import Blueprint, flash, redirect, render_template, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from flask_wtf import FlaskForm
from wtforms import EmailField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Length, Regexp

from .extensions import db, limiter, login_manager
from .formularios import PATRON_CORREO, recortar
from .logging_seguridad import enmascarar_correo, registrar
from .models import Usuario, ahora_utc
from .seguridad import HASH_FICTICIO, hash_password, necesita_rehash, verificar_password

bp = Blueprint("auth", __name__)

# T-17 / H-07 (CWE-204): mensaje ÚNICO para usuario inexistente, contraseña incorrecta,
# cuenta bloqueada o cuenta inactiva.
MENSAJE_ERROR_LOGIN = "Correo o contraseña incorrectos."

# T-01 / T-23 / H-03: bloqueo temporal (nunca permanente) tras 10 fallos seguidos.
MAX_FALLOS = 10
DURACION_BLOQUEO = timedelta(minutes=15)


class LoginForm(FlaskForm):
    # Flask-WTF añade y valida el token CSRF del formulario (T-09).
    # T-07: correo recortado, máximo 254 y con formato válido antes de llegar a la consulta.
    correo = EmailField(
        "Correo",
        filters=[recortar],
        validators=[DataRequired(), Length(max=254), Regexp(PATRON_CORREO)],
    )
    contrasena = PasswordField("Contraseña", validators=[DataRequired(), Length(max=128)])
    enviar = SubmitField("Iniciar sesión")


class LogoutForm(FlaskForm):
    enviar = SubmitField("Cerrar sesión")


@login_manager.user_loader
def cargar_usuario(user_id: str):
    usuario = db.session.get(Usuario, int(user_id))
    # T-25: una cuenta desactivada pierde la sesión en la siguiente petición.
    if usuario is None or not usuario.activo:
        return None
    return usuario


@bp.app_context_processor
def formulario_logout():
    # Disponible en todas las plantillas para el botón de cerrar sesión (POST + CSRF).
    # formdata=None: solo se dibuja el botón; no se lee el cuerpo de la petición actual
    # (si no, una petición de más de 64 KB volvería a lanzar 413 dentro de la página de error).
    return {"logout_form": LogoutForm(formdata=None)}


@bp.route("/login", methods=["GET", "POST"])
# T-01 / H-03: máximo 5 intentos por minuto por IP en POST /login (429 al sexto).
# Almacenamiento en memoria → gunicorn con 1 worker (T-28), ver extensions.py.
@limiter.limit("5 per minute", methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("auth.inicio"))

    form = LoginForm()
    if form.validate_on_submit():
        correo = form.correo.data.lower()
        usuario = db.session.scalar(
            db.select(Usuario).filter_by(correo=correo)  # T-07: ORM con parámetro ligado
        )

        if usuario is None:
            # T-17 / H-07: se verifica contra un hash ficticio para igualar el tiempo de respuesta.
            verificar_password(HASH_FICTICIO, form.contrasena.data)
            # H-10: correo inexistente → se registra ENMASCARADO (r***@example.com), nunca completo.
            registrar("login_fallido", "denegado", motivo="usuario_inexistente",
                      correo=enmascarar_correo(correo))
            flash(MENSAJE_ERROR_LOGIN, "error")
            return render_template("login.html", form=form), 200

        # Siempre se verifica la contraseña (mismo costo en todos los casos).
        contrasena_ok = verificar_password(usuario.password_hash, form.contrasena.data)

        if usuario.esta_bloqueado() or not usuario.activo:
            # T-01 / T-23 / T-25: cuenta bloqueada o inactiva → mismo mensaje genérico,
            # aunque la contraseña sea correcta.
            motivo = "cuenta_inactiva" if not usuario.activo else "cuenta_bloqueada"
            registrar("login_fallido", "denegado", usuario_id=usuario.id, motivo=motivo)
            flash(MENSAJE_ERROR_LOGIN, "error")
            return render_template("login.html", form=form), 200

        if not contrasena_ok:
            # T-01 / T-23 / H-03: contador de fallos en la BD; al llegar a 10, bloqueo de 15 min.
            # Sin try/except: si la BD falla, la petición falla (T-27, fallo cerrado).
            usuario.intentos_fallidos += 1
            bloqueada_ahora = usuario.intentos_fallidos >= MAX_FALLOS
            if bloqueada_ahora:
                usuario.bloqueado_hasta = ahora_utc() + DURACION_BLOQUEO
                usuario.intentos_fallidos = 0
            db.session.commit()
            # H-10: nunca se registra la contraseña enviada; solo el id de la cuenta objetivo.
            registrar("login_fallido", "denegado", usuario_id=usuario.id, motivo="contrasena_incorrecta")
            if bloqueada_ahora:
                registrar("cuenta_bloqueada", "bloqueada", usuario_id=usuario.id)
            flash(MENSAJE_ERROR_LOGIN, "error")
            return render_template("login.html", form=form), 200

        # Inicio de sesión correcto.
        usuario.intentos_fallidos = 0
        usuario.bloqueado_hasta = None
        if necesita_rehash(usuario.password_hash):
            # T-01: rehash si cambiaron los parámetros de Argon2 (check_needs_rehash).
            usuario.password_hash = hash_password(form.contrasena.data)
        db.session.commit()

        # T-03: se descarta la sesión anterior antes de autenticar (evita fijación de sesión).
        session.clear()
        login_user(usuario, remember=False)  # T-03: sin "recordarme".
        session.permanent = True  # T-02: aplica PERMANENT_SESSION_LIFETIME (30 min).
        registrar("login_exitoso", "exito", usuario_id=usuario.id)
        # Redirección fija al inicio: no se usa el parámetro "next" (evita redirecciones abiertas).
        return redirect(url_for("auth.inicio"))

    if form.is_submitted():
        # T-17 / H-07: un formulario inválido (correo sin formato, campo vacío o demasiado
        # largo) recibe el mismo mensaje genérico; no se detalla qué campo falló.
        registrar("login_fallido", "denegado", motivo="formulario_invalido",
                  correo=enmascarar_correo(form.correo.data or ""))
        flash(MENSAJE_ERROR_LOGIN, "error")
    return render_template("login.html", form=form)


# T-03 / T-09: logout real solo por POST con token CSRF; GET responde 405.
@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    form = LogoutForm()
    if not form.validate_on_submit():
        # CSRFProtect ya rechaza con 400 un POST sin token; esto cubre cualquier otro caso.
        return redirect(url_for("auth.inicio"))
    usuario_id = current_user.id  # se guarda antes de cerrar la sesión
    logout_user()
    session.clear()  # T-03: no queda nada de la sesión anterior.
    registrar("logout", "exito", usuario_id=usuario_id)
    flash("Sesión cerrada.", "info")
    return redirect(url_for("auth.login"))


@bp.route("/")
@login_required
def inicio():
    return render_template("inicio.html")
