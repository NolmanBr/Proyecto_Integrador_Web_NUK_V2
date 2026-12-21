"""Registro de eventos de seguridad (H-10, CWE-778; T-13, T-14, T-15).

Una línea por evento en la salida estándar (Render la recoge como log del servicio):

    2026-12-18T15:04:05+00:00 evento=login_fallido usuario_id=- ip='127.0.0.1' ruta='/login' resultado=denegado motivo='usuario_inexistente' correo='r***@example.com'

NUNCA se registran contraseñas, hashes, tokens CSRF, cookies, contenido de reportes o comentarios,
teléfonos ni correos completos. Solo se aceptan las claves extra de CLAVES_PERMITIDAS.

Inyección en logs (CWE-117): todo valor se limpia (sin saltos de línea ni caracteres de control)
y se escribe con repr(), entre comillas, para que un valor con espacios no pueda simular
otro campo como "resultado=exito".
"""
import logging
import sys
import unicodedata
from datetime import datetime, timezone

from flask import has_request_context, request
from flask_login import current_user

LONGITUD_MAXIMA = 200

# Claves extra permitidas. Cualquier otra se rechaza (evita registrar por descuido un dato sensible).
CLAVES_PERMITIDAS = frozenset(
    {"motivo", "correo", "reporte_id", "objetivo_id", "rol", "estado_anterior", "estado_nuevo", "excepcion"}
)


class _SalidaEstandar(logging.StreamHandler):
    """Escribe en el sys.stdout vigente en cada evento (no en el que existía al importar)."""

    def emit(self, record):
        self.stream = sys.stdout
        super().emit(record)


logger = logging.getLogger("seguridad")
logger.setLevel(logging.INFO)
logger.propagate = False  # no se duplica en el logger raíz
if not logger.handlers:
    _handler = _SalidaEstandar()
    _handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(_handler)


def limpiar(valor) -> str:
    """Quita saltos de línea y caracteres de control y corta la longitud.

    Se eliminan las categorías Unicode C* (\\r, \\n, \\t, \\x00-\\x1f, \\x7f, U+0085, caracteres de
    formato...) y los separadores de línea y párrafo U+2028 / U+2029."""
    texto = str(valor)
    texto = "".join(
        c for c in texto
        # LS (U+2028) y PS (U+2029) son categoría Zl / Zp, no "C": por eso se excluyen aparte.
        # Se escriben como secuencias de escape, nunca como caracteres literales invisibles.
        if unicodedata.category(c)[0] != "C" and c not in "\u2028\u2029"
    )
    return texto[:LONGITUD_MAXIMA]


def enmascarar_correo(correo) -> str:
    """'rosa@example.com' → 'r***@example.com'. Nunca se registra el correo completo."""
    texto = limpiar(correo)
    local, arroba, dominio = texto.partition("@")
    if not arroba:
        return (local[:1] + "***") if local else "***"
    return f"{local[:1]}***@{dominio[:100]}"


def _usuario_id() -> str:
    if has_request_context() and current_user and current_user.is_authenticated:
        return str(current_user.id)
    return "-"


def registrar(evento: str, resultado: str, usuario_id=None, **extra) -> None:
    """Escribe un evento de seguridad en una sola línea.

    usuario_id: por defecto el usuario de la sesión actual ("-" si no hay); se puede pasar
    explícito cuando la sesión aún no existe (login) o ya se cerró (logout).
    """
    desconocidas = set(extra) - CLAVES_PERMITIDAS
    if desconocidas:
        # Error de programación: se detiene en vez de registrar un dato no revisado.
        raise ValueError(f"Claves de log no permitidas: {sorted(desconocidas)}")

    if has_request_context():
        ip, ruta = request.remote_addr or "-", request.path
    else:
        ip, ruta = "-", "-"  # p. ej. comandos de CLI

    partes = [
        datetime.now(timezone.utc).isoformat(timespec="seconds"),
        f"evento={limpiar(evento)}",
        f"usuario_id={limpiar(usuario_id if usuario_id is not None else _usuario_id())}",
        f"ip={limpiar(ip)!r}",
        f"ruta={limpiar(ruta)!r}",
        f"resultado={limpiar(resultado)}",
    ]
    partes += [f"{clave}={limpiar(valor)!r}" for clave, valor in extra.items()]
    logger.info(" ".join(partes))
