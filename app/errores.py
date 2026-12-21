"""Páginas de error genéricas en español (H-08, CWE-209; T-17).

Ninguna respuesta de error muestra trazas, rutas de archivos, versiones, consultas SQL ni la
descripción interna de la excepción (error.description). Los eventos de seguridad asociados
(403, 429, CSRF, 500) se registran en app/logging_seguridad.py (H-10).
"""
from flask import Flask, render_template
from flask_wtf.csrf import CSRFError

from .logging_seguridad import registrar

MENSAJES = {
    # T-09 / H-04: no se dice si el token faltaba, expiró o no coincidía.
    400: ("Solicitud no válida", "La solicitud no se pudo procesar. Recarga la página e inténtalo de nuevo."),
    # H-02 / T-05 / T-24: no se explica qué permiso falta.
    403: ("Acceso denegado", "No tienes permiso para ver esta página."),
    # H-01: el mismo mensaje para lo que no existe y para lo que es de otro residente.
    404: ("Página no encontrada", "La página que buscas no existe."),
    405: ("Método no permitido", "Esta acción no está disponible de esa forma."),
    # T-21: cuerpo por encima de MAX_CONTENT_LENGTH.
    413: ("Solicitud demasiado grande", "Los datos enviados superan el tamaño permitido."),
    # T-01 / T-21: límite de Flask-Limiter excedido; no se revela el límite exacto.
    429: ("Demasiadas solicitudes", "Hiciste demasiadas solicitudes en poco tiempo. Espera un momento e inténtalo de nuevo."),
    500: ("Error interno", "Ocurrió un error inesperado. Inténtalo de nuevo más tarde."),
}

# Respuesta de último recurso si la plantilla tampoco se puede dibujar (p. ej. la base de datos
# está caída y base.html necesita current_user). Texto fijo, sin nada de la excepción.
HTML_500_MINIMO = (
    '<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>Error interno</title></head>'
    "<body><h1>Error interno</h1><p>Ocurrió un error inesperado. Inténtalo de nuevo más tarde.</p></body></html>"
)


def pagina_error(codigo: int):
    titulo, mensaje = MENSAJES[codigo]
    return render_template("error.html", titulo=titulo, mensaje=mensaje), codigo


def registrar_errores(app: Flask) -> None:
    @app.errorhandler(CSRFError)
    def error_csrf(_error):
        # T-09 / H-04: nunca se muestra error.description ("The CSRF token is missing.").
        registrar("csrf_invalido", "denegado")
        return pagina_error(400)

    @app.errorhandler(400)
    def error_400(_error):
        return pagina_error(400)

    @app.errorhandler(403)
    def error_403(_error):
        # H-02 / T-24: todo 403 (rol incorrecto) queda registrado con el usuario y la ruta.
        registrar("acceso_denegado", "denegado")
        return pagina_error(403)

    @app.errorhandler(404)
    def error_404(_error):
        return pagina_error(404)

    @app.errorhandler(405)
    def error_405(error):
        respuesta, codigo = pagina_error(405)
        # Se conserva la cabecera Allow que exige HTTP para un 405 (no revela nada interno).
        cabeceras = {"Allow": ", ".join(error.valid_methods)} if getattr(error, "valid_methods", None) else {}
        return respuesta, codigo, cabeceras

    @app.errorhandler(413)
    def error_413(_error):
        return pagina_error(413)

    @app.errorhandler(429)
    def error_429(_error):
        registrar("limite_excedido", "denegado")
        return pagina_error(429)

    @app.errorhandler(500)
    def error_500(error):
        # H-08: Flask ya escribió la traza en el log del servidor (stderr); al cliente no le llega nada.
        # Solo el nombre de la clase de la excepción original, nunca su mensaje (puede llevar SQL o datos).
        original = getattr(error, "original_exception", None) or error
        try:
            registrar("error_interno", "error", excepcion=type(original).__name__)
            return pagina_error(500)
        except Exception:
            # T-27: si el registro o la propia página de error fallan (p. ej. BD caída al leer
            # current_user), se responde igual con un 500 genérico; nunca se devuelve la traza.
            return HTML_500_MINIMO, 500
