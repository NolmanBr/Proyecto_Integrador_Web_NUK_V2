"""Formularios Flask-WTF de reportes y administración.

Todos heredan de FlaskForm, así que llevan y validan el token CSRF (T-09 / H-04).
Ningún formulario de residente declara usuario_id, estado, solución ni rol (T-06 / T-25):
aunque el navegador los envíe, WTForms los ignora porque no son campos del formulario.
"""
from flask_wtf import FlaskForm
from wtforms import (
    EmailField,
    PasswordField,
    SelectField,
    StringField,
    SubmitField,
    TextAreaField,
)
from wtforms.fields.choices import SelectChoice
from wtforms.validators import DataRequired, EqualTo, Length, Optional, Regexp

from .models import CATEGORIAS, ROLES

ETIQUETAS_CATEGORIA = {
    "plomeria": "Plomería",
    "electricidad": "Electricidad",
    "ruido": "Ruido",
    "areas_comunes": "Áreas comunes",
    "seguridad": "Seguridad",
    "otro": "Otro",
}
ETIQUETAS_ESTADO = {"abierto": "Abierto", "en_proceso": "En proceso", "cerrado": "Cerrado"}

# T-07: formato básico de correo (algo@dominio.tld, sin espacios). Se usa en el login y al
# crear usuarios. Con Regexp se evita un paquete extra (el validador Email de WTForms lo exige).
PATRON_CORREO = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
# T-07: listas blancas de caracteres para campos de formato conocido.
PATRON_TELEFONO = r"^[0-9+()\- ]{7,30}$"
PATRON_APARTAMENTO = r"^[A-Za-z0-9\- ]{1,20}$"

# Mensajes de validación en español (WTForms los trae en inglés por defecto).
OBLIGATORIO = "Este campo es obligatorio."


def entre(minimo: int, maximo: int) -> Length:
    return Length(minimo, maximo, message=f"Debe tener entre {minimo} y {maximo} caracteres.")


def hasta(maximo: int) -> Length:
    return Length(max=maximo, message=f"Debe tener como máximo {maximo} caracteres.")


def recortar(valor):
    return valor.strip() if isinstance(valor, str) else valor


class ReporteForm(FlaskForm):
    # T-08 / T-21: longitudes máximas iguales a las columnas del modelo.
    titulo = StringField("Título", filters=[recortar], validators=[DataRequired(OBLIGATORIO), entre(5, 120)])
    # T-07: SelectField rechaza cualquier valor fuera de la lista cerrada.
    categoria = SelectField(
        "Categoría",
        choices=[SelectChoice(c, ETIQUETAS_CATEGORIA[c]) for c in CATEGORIAS],
        validators=[DataRequired(OBLIGATORIO)],
    )
    descripcion = TextAreaField(
        "Descripción", filters=[recortar], validators=[DataRequired(OBLIGATORIO), entre(10, 2000)]
    )
    enviar = SubmitField("Crear reporte")


class ComentarioForm(FlaskForm):
    texto = TextAreaField(
        "Comentario", filters=[recortar], validators=[DataRequired(OBLIGATORIO), entre(1, 1000)]
    )
    enviar = SubmitField("Comentar")


class CambioEstadoForm(FlaskForm):
    # T-05: solo los estados de destino posibles; la transición se valida en el servidor
    # contra TRANSICIONES (models.py). "abierto" no es un destino válido nunca.
    estado = SelectField(
        "Nuevo estado",
        choices=[SelectChoice("en_proceso", "En proceso"), SelectChoice("cerrado", "Cerrado")],
        validators=[DataRequired(OBLIGATORIO)],
    )
    # Obligatoria solo al cerrar: se comprueba en la ruta.
    solucion = TextAreaField(
        "Solución (obligatoria al cerrar)",
        filters=[recortar],
        validators=[Optional(), hasta(2000)],
    )
    enviar = SubmitField("Cambiar estado")


class UsuarioForm(FlaskForm):
    correo = EmailField(
        "Correo",
        filters=[recortar],
        validators=[
            DataRequired(OBLIGATORIO),
            hasta(254),
            Regexp(PATRON_CORREO, message="Correo no válido."),
        ],
    )
    nombre = StringField("Nombre", filters=[recortar], validators=[DataRequired(OBLIGATORIO), hasta(100)])
    apartamento = StringField(
        "Apartamento",
        filters=[recortar],
        validators=[
            DataRequired(OBLIGATORIO),
            hasta(20),
            Regexp(PATRON_APARTAMENTO, message="Solo letras, números, espacios y guiones."),
        ],
    )
    telefono = StringField(
        "Teléfono (opcional)",
        filters=[recortar],
        validators=[
            Optional(),
            hasta(30),
            Regexp(PATRON_TELEFONO, message="Solo dígitos, espacios, +, - y paréntesis (7 a 30)."),
        ],
    )
    # T-25: el rol solo se asigna al crear y se valida contra la lista blanca ROLES.
    rol = SelectField("Rol", choices=[SelectChoice(r, r) for r in ROLES], validators=[DataRequired(OBLIGATORIO)])
    # T-01: el mínimo de 12 caracteres lo aplica hash_password(); aquí solo el máximo.
    contrasena = PasswordField("Contraseña", validators=[DataRequired(OBLIGATORIO), hasta(128)])
    confirmacion = PasswordField(
        "Repite la contraseña",
        validators=[DataRequired(OBLIGATORIO), EqualTo("contrasena", message="Las contraseñas no coinciden.")],
    )
    enviar = SubmitField("Crear usuario")


class AccionForm(FlaskForm):
    """Formulario vacío: solo aporta el token CSRF a acciones POST (desactivar usuario)."""

    enviar = SubmitField("Desactivar")
