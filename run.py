"""Punto de entrada.

Local:      flask --app run run        (lee el .env gracias a python-dotenv; el .env no se sube)
Producción: gunicorn run:app   (lee gunicorn.conf.py: 1 worker, timeout 30, puerto $PORT)

T-28: 1 solo worker porque Flask-Limiter guarda los contadores en memoria por proceso.
T-29: en producción nunca se usa "flask run" ni FLASK_DEBUG=1 (depurador de Werkzeug).
"""
from app import create_app

app = create_app()
