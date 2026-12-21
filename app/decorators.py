"""Decoradores de autorización (control de acceso por rol en el servidor)."""
from functools import wraps

from flask import abort
from flask_login import current_user

from .extensions import login_manager


def verificar_rol(rol: str):
    """Comprueba la sesión y el rol del usuario actual.

    Devuelve la respuesta de redirección a /login si no hay sesión; si el rol no coincide
    corta con 403. Devuelve None si el acceso está permitido.
    """
    if not current_user.is_authenticated:
        return login_manager.unauthorized()
    # H-02 / T-24 (CWE-862): el rol se lee de la BD en cada petición (user_loader),
    # nunca de la cookie ni de un campo del formulario. Rol distinto → 403.
    if current_user.rol != rol:
        abort(403)
    return None


def rol_requerido(rol: str):
    """@rol_requerido("admin"): solo deja pasar a usuarios autenticados con ese rol."""

    def decorador(vista):
        @wraps(vista)
        def envoltura(*args, **kwargs):
            respuesta = verificar_rol(rol)
            if respuesta is not None:
                return respuesta
            return vista(*args, **kwargs)

        return envoltura

    return decorador
