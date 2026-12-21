"""Configuración de gunicorn para producción (la lee sola: `gunicorn run:app`).

Lista para el Dockerfile del check 5:  CMD ["gunicorn", "run:app"]
Nunca "flask run" en producción (T-29): es el servidor de desarrollo de Werkzeug.
"""
import os

# T-28: UN solo worker. Flask-Limiter guarda los contadores en memoria por proceso; con N workers
# el límite real de /login sería 5 × N intentos por minuto. Para escalar, usar Redis.
workers = 1

# Render indica el puerto en la variable PORT.
bind = f"0.0.0.0:{os.environ.get('PORT', '8000')}"

# T-21: una petición que tarda más de 30 s se corta (no deja al único worker colgado).
timeout = 30

# Registros de acceso y de errores a la salida estándar (Render los recoge, H-10).
accesslog = "-"
errorlog = "-"

# Desactiva el socket de control de Gunicorn (evita crear archivos en /home/app y reduce superficie).
control_socket_disable = True


def on_starting(_server):
    # T-29 / H-08: si alguien deja FLASK_DEBUG activo en el entorno de producción, gunicorn no arranca.
    if os.environ.get("FLASK_DEBUG", "").strip().lower() in {"1", "true", "si", "sí", "yes", "on"}:
        raise RuntimeError("FLASK_DEBUG está activo: gunicorn no arranca en modo depuración.")
