# Proyecto Integrador Aplicaciones Seguras 2026 — PH Reportes

Aplicación web en **Flask** con **SQLAlchemy**, **Argon2id**, **CSRF**, **Flask-Limiter**, control de acceso por rol y por objeto (IDOR), registro estructurado de eventos de seguridad y despliegue con **Gunicorn** en **Docker**.

## Variables de entorno

Copia `.env.example` a `.env` para desarrollo local (nunca subas `.env` al repositorio):

| Variable | Obligatoria | Descripción |
|---|---|---|
| `SECRET_KEY` | Sí | Clave secreta aleatoria (`python -c "import secrets; print(secrets.token_hex(32))"`) |
| `DATABASE_URL` | Sí | URI de SQLAlchemy (p. ej. `sqlite:///ph_reportes.db` en local o `postgresql://...` en producción) |
| `SESSION_COOKIE_SECURE` | No (default `true`) | Dejar en `true` en producción (HTTPS). Usar `false` solo en local sobre `http://127.0.0.1` |
| `BEHIND_PROXY` | No (default `false`) | Poner `true` solo en Render (hay un proxy de confianza delante): así el límite de intentos usa la IP real de cada cliente. En local déjalo en `false` |
| `FLASK_DEBUG` | No (default `false`) | Solo para desarrollo local. Gunicorn y producción se niegan a arrancar si está activo |
| `PORT` | No (default `8000`) | Puerto donde escucha Gunicorn |

## Ejecución local

Con Python 3.12 (o compatible):

```sh
python -m venv .venv
# Activar el entorno virtual (.venv\Scripts\activate en Windows o source .venv/bin/activate en Linux/macOS)
python -m pip install -r requirements.txt
```

Configura las variables de entorno en `.env`, crea usuarios semilla (o uno manual) y arranca el servidor de desarrollo:

```sh
flask --app run sembrar
# o bien: flask --app run crear-usuario
flask --app run run
```

La aplicación estará disponible en `http://127.0.0.1:5000/login`.

## Estado del servicio

`GET /health` responde `{"estado": "ok"}` (200) si la base de datos responde y `{"estado": "error"}` (503) si no. No requiere sesión y no devuelve datos internos.

## Pruebas

```sh
python -m pytest -q
```

Con cobertura:

```sh
python -m pytest --cov=app --cov-report=term-missing
```

## Ejecución con Docker / Producción

El contenedor arranca con `gunicorn run:app` (leyendo `gunicorn.conf.py`, con **1 solo worker** para que los contadores en memoria de Flask-Limiter apliquen el límite exacto de 5 intentos por minuto en `POST /login`).

```sh
docker build -t ph-reportes .
docker run --rm -p 8000:8000 \
  -e SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')" \
  -e DATABASE_URL="sqlite:///:memory:" \
  -e SESSION_COOKIE_SECURE=false \
  ph-reportes
```

En producción (HTTPS), omitir `SESSION_COOKIE_SECURE=false` (queda en `true` por defecto) y usar una base de datos PostgreSQL persistente en `DATABASE_URL`.

## Controles principales de autenticación

- **Hash de contraseñas:** Argon2id (`argon2-cffi`, perfil RFC 9106) con longitud mínima de 12 caracteres y rehash automático si cambian los parámetros.
- **Cookies de sesión:** `HttpOnly`, `Secure` (por defecto `True`), `SameSite=Lax`, expiración de 30 minutos y regeneración (`session.clear()`) al iniciar sesión. Sin cookie `remember_token`.
- **Rate limit:** `5 per minute` por IP en `POST /login` (HTTP 429 al sexto intento), además de bloqueo temporal de 15 minutos tras 10 fallos seguidos por cuenta.
- **Prevención de enumeración de usuarios:** mensaje único (`"Correo o contraseña incorrectos."`) para usuario inexistente, contraseña incorrecta, cuenta bloqueada, cuenta inactiva o formulario inválido, verificando siempre contra un hash Argon2id ficticio cuando el correo no existe.
- **Logout seguro:** únicamente vía `POST /logout` con token CSRF (`GET` responde 405).

## Análisis con SonarCloud

Configurado en `sonar-project.properties` y ejecutado automáticamente desde `.github/workflows/pipeline.yml` (junto con `pytest`, `gitleaks`, `pip-audit`, smoke test de imagen, `trivy` y generación de SBOM).
