"""Comandos de CLI: "flask crear-usuario" (única forma de crear cuentas sueltas; no hay
autorregistro) y "flask sembrar" (datos semilla ficticios para una base vacía, T-23)."""
import re
import secrets

import click
from flask import Flask

from .extensions import db
from .formularios import PATRON_CORREO
from .logging_seguridad import registrar
from .models import ROLES, Usuario
from .seguridad import ContrasenaInvalida, LONGITUD_MINIMA, hash_password


@click.command("crear-usuario")
def crear_usuario():
    """Crea un usuario pidiendo los datos de forma interactiva.

    La contraseña se pide oculta y confirmada; NUNCA se acepta como argumento
    de línea de comandos ni se lee de archivos del repositorio.
    """
    correo = click.prompt("Correo").strip().lower()
    if len(correo) > 254 or not re.fullmatch(PATRON_CORREO, correo):  # T-07: mismo formato que la web
        raise click.ClickException("Correo no válido.")
    existe = db.session.scalar(
        db.select(Usuario).filter_by(correo=correo)  # T-07: ORM con parámetro ligado
    )
    if existe is not None:
        raise click.ClickException("Ya existe un usuario con ese correo.")

    nombre = click.prompt("Nombre").strip()
    apartamento = click.prompt("Apartamento").strip()
    telefono = click.prompt("Teléfono (opcional)", default="", show_default=False).strip()
    rol = click.prompt("Rol", type=click.Choice(ROLES), default="residente")

    # T-01: contraseña oculta, confirmada y de al menos 12 caracteres.
    contrasena = click.prompt(
        f"Contraseña (mínimo {LONGITUD_MINIMA} caracteres)",
        hide_input=True,
        confirmation_prompt="Repite la contraseña",
    )
    try:
        password_hash = hash_password(contrasena)
    except ContrasenaInvalida as error:
        raise click.ClickException(str(error)) from None

    usuario = Usuario(
        correo=correo,
        nombre=nombre,
        apartamento=apartamento,
        telefono=telefono or None,
        rol=rol,
        password_hash=password_hash,
    )
    db.session.add(usuario)
    db.session.commit()
    registrar("usuario_creado", "exito", objetivo_id=usuario.id, rol=usuario.rol)  # H-10
    click.echo(f"Usuario creado con id {usuario.id} y rol {usuario.rol}.")


# T-23: al menos DOS administradores, para que el bloqueo temporal de uno (10 fallos) no deje
# el sistema sin quien lo administre. Solo datos ficticios (@example.com).
USUARIOS_SEMILLA = (
    ("admin1@example.com", "Administración Uno", "ADM-1", "admin"),
    ("admin2@example.com", "Administración Dos", "ADM-2", "admin"),
    ("residente1@example.com", "Residente Uno", "1A", "residente"),
    ("residente2@example.com", "Residente Dos", "2B", "residente"),
)


@click.command("sembrar")
def sembrar():
    """Crea los usuarios semilla ficticios si la base de datos no tiene ningún usuario.

    Las contraseñas son aleatorias (secrets), se muestran UNA sola vez en esta terminal y
    nunca se escriben en archivos ni en el repositorio. Cámbialas o guárdalas en un gestor.
    """
    if db.session.scalar(db.select(db.func.count(Usuario.id))):
        raise click.ClickException("La base de datos ya tiene usuarios; no se siembra nada.")

    credenciales = []
    for correo, nombre, apartamento, rol in USUARIOS_SEMILLA:
        contrasena = secrets.token_urlsafe(18)  # 24 caracteres, cumple el mínimo de 12
        usuario = Usuario(
            correo=correo,
            nombre=nombre,
            apartamento=apartamento,
            rol=rol,
            password_hash=hash_password(contrasena),
        )
        db.session.add(usuario)
        credenciales.append((usuario, contrasena))
    db.session.commit()

    click.echo("Usuarios semilla creados. Las contraseñas no se volverán a mostrar:")
    for usuario, contrasena in credenciales:
        registrar("usuario_creado", "exito", objetivo_id=usuario.id, rol=usuario.rol)
        click.echo(f"  {usuario.rol:<10} {usuario.correo:<26} {contrasena}")


def registrar_cli(app: Flask) -> None:
    app.cli.add_command(crear_usuario)
    app.cli.add_command(sembrar)
