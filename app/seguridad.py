"""Hash y verificación de contraseñas con Argon2id (argon2-cffi)."""
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

# T-01 / H-03: Argon2id con los parámetros por defecto de argon2-cffi (perfil RFC 9106).
# Nunca texto plano, MD5 ni SHA-1.
_hasher = PasswordHasher()

LONGITUD_MINIMA = 12

# T-17 / H-07: hash ficticio de una contraseña aleatoria, generado al arrancar. Cuando el correo
# no existe se verifica igual contra este hash para que el tiempo de respuesta no revele
# si el usuario existe.
HASH_FICTICIO = _hasher.hash(secrets.token_urlsafe(32))


class ContrasenaInvalida(ValueError):
    pass


def hash_password(contrasena: str) -> str:
    # T-01: longitud mínima de 12 caracteres al crear usuarios.
    if len(contrasena) < LONGITUD_MINIMA:
        raise ContrasenaInvalida(
            f"La contraseña debe tener al menos {LONGITUD_MINIMA} caracteres."
        )
    return _hasher.hash(contrasena)


def verificar_password(hash_guardado: str, contrasena: str) -> bool:
    """True si coincide. Solo se capturan los errores de 'no coincide / hash inválido';
    cualquier otro error se propaga (T-27: fallo cerrado, nada de except: pass)."""
    try:
        return _hasher.verify(hash_guardado, contrasena)
    except (VerificationError, InvalidHashError):
        return False


def necesita_rehash(hash_guardado: str) -> bool:
    # Si cambian los parámetros de Argon2, el hash se regenera en el siguiente login correcto.
    return _hasher.check_needs_rehash(hash_guardado)
