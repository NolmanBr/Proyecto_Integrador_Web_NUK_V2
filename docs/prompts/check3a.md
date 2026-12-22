# Tarea: CHECK 3 — Sesión A: estructura base y autenticación segura

## Contexto
Lee primero CLAUDE.md, docs/enunciado.pdf (sección "CHECK 3" y "C. Uso de agentes de IA"),
docs/01-modelo-de-amenazas.md (sección 5, lista de tareas del check 3) y
docs/02-analisis-de-vulnerabilidades.md (sección 4, priorización).
El check 3 se hace en 4 sesiones. ESTA es la sesión A: estructura del proyecto, modelos,
configuración segura y autenticación. NO implementes todavía las rutas de reportes ni de
administración (sesión B), CSRF en formularios de reportes (sesión C) ni el manejo de errores
y logs (sesión D), salvo lo mínimo indicado aquí.

## Antes de escribir código
1. Verifica que Python 3.11 o superior esté instalado (`python --version`). Si no, detente y avísame.
2. Crea la rama feat/check3-a-auth desde main actualizado.
3. Propón la lista de dependencias con versión fija. Para CADA paquete confirma en pypi.org
   que existe, que es el oficial (nombre exacto, mantenedor, repositorio) y que tiene
   mantenimiento reciente. Muéstrame la tabla paquete | versión | enlace PyPI | para qué
   antes de instalar nada. Paquetes esperados: Flask, Flask-SQLAlchemy, Flask-Login,
   Flask-WTF, Flask-Limiter, argon2-cffi, python-dotenv, psycopg (o psycopg2-binary),
   gunicorn, pytest. No agregues otros sin justificarlo.

## Estructura a crear
```
app/__init__.py        fábrica create_app(), configuración, extensiones
app/config.py          lectura de configuración SOLO desde variables de entorno
app/extensions.py      db, login_manager, csrf, limiter
app/models.py          Usuario (y los modelos Reporte y Comentario, solo definidos)
app/auth.py            blueprint de login y logout
app/cli.py             comando "flask crear-usuario"
app/templates/base.html, app/templates/login.html, app/templates/inicio.html
tests/conftest.py, tests/test_auth.py
run.py, requirements.txt, .env.example
```

## Requisitos de seguridad (cada uno debe ser verificable en código)
### Configuración y secretos
- SECRET_KEY, DATABASE_URL y demás valores SOLO desde variables de entorno.
  Si falta SECRET_KEY, la app NO arranca (fallo cerrado, sin valor por defecto).
- .env.example con nombres de variables y valores ficticios (`SECRET_KEY=cambia-esto`).
  En desarrollo local se usa SQLite vía DATABASE_URL en el .env (que NO se sube).
- DEBUG siempre apagado salvo que una variable de entorno lo active explícitamente en local.

### Modelos
- Usuario: id, correo (único), nombre, apartamento, telefono, password_hash, rol
  ("residente" o "admin"), activo (bool), intentos_fallidos, bloqueado_hasta, creado_en.
- Reporte: id, usuario_id (FK), titulo, categoria, descripcion, estado
  ("abierto", "en_proceso", "cerrado"), solucion, creado_en, actualizado_en.
- Comentario: id, reporte_id (FK), usuario_id (FK), texto, creado_en.
- Solo ORM (SQLAlchemy). Nada de SQL armado con texto.

### Contraseñas
- Hash con Argon2id (argon2-cffi, parámetros por defecto o más fuertes). Nunca texto plano,
  MD5 ni SHA-1. Rehash si los parámetros cambian (check_needs_rehash).
- Longitud mínima de 12 caracteres al crear usuarios.

### Inicio de sesión
- Límite de 5 intentos por minuto por IP en POST /login (Flask-Limiter).
  Almacenamiento en memoria; documenta en un comentario que se usa 1 worker de gunicorn (T-28).
- Bloqueo de la cuenta 15 minutos tras 10 fallos seguidos (intentos_fallidos, bloqueado_hasta).
- Mensaje de error ÚNICO e idéntico para usuario inexistente, contraseña incorrecta,
  cuenta bloqueada o inactiva: "Correo o contraseña incorrectos." (CWE-204).
- Si el correo no existe, verifica igual contra un hash ficticio para que el tiempo de
  respuesta no revele si el usuario existe.
- El formulario de login usa Flask-WTF con token CSRF.

### Sesiones
- Flask-Login con session_protection = "strong". Sin "recordarme".
- Cookie: HttpOnly=True, Secure=True (configurable SOLO para desarrollo local en http),
  SameSite="Lax". Duración máxima de la sesión: 30 minutos.
- Al iniciar sesión, limpia la sesión anterior (evita fijación de sesión).
- Logout real: POST /logout con CSRF, logout_user() y session.clear(). Nada de GET para salir.

### Usuarios iniciales (sin autorregistro)
- Comando `flask crear-usuario` que pide correo, nombre, apartamento, rol y contraseña de
  forma interactiva (contraseña oculta y confirmada). NUNCA contraseñas en el código,
  en argumentos de línea de comandos ni en archivos del repo.
- No existe ruta pública de registro.

### Pantallas
- Plantillas simples en español. Jinja2 con escape automático; PROHIBIDO usar |safe.
- inicio.html: muestra "Hola, <nombre> (<rol>)" y el botón de cerrar sesión.

## Pruebas (pytest, base SQLite en memoria)
- Login correcto redirige al inicio; login incorrecto muestra el mensaje genérico.
- El mensaje es idéntico para usuario inexistente y contraseña incorrecta.
- El hash guardado empieza con "$argon2id$".
- Tras 10 fallos la cuenta queda bloqueada aunque la contraseña sea correcta.
- El sexto intento en un minuto devuelve 429.
- Logout por GET no funciona; por POST cierra la sesión.
- La cookie de sesión tiene HttpOnly y SameSite=Lax.
- La app no arranca sin SECRET_KEY.

## Reglas
- Solo datos ficticios (@example.com). No escribas secretos reales en ningún archivo.
- No modifiques docs/01 ni docs/02. No toques .github/.
- Comentarios en el código que referencien la amenaza o hallazgo que mitiga
  (por ejemplo `# T-01 / H-03: límite de intentos`), para facilitar los permalinks de docs/03.
- No hagas commit ni push hasta que yo revise.

## Verificación final
Muéstrame esta lista marcada con evidencia (archivo:línea o salida de comando):
- [ ] Tabla de dependencias verificadas en PyPI con versión fija en requirements.txt.
- [ ] La app arranca en local con `flask run` usando el .env (no subido).
- [ ] Todas las pruebas pasan (`pytest -v`, pega la salida).
- [ ] Argon2id, límite de intentos, bloqueo, mensaje genérico, cookie segura y logout POST:
      archivo y líneas de cada uno.
- [ ] `git status`: el .env NO aparece; .env.example sí.
- [ ] Búsqueda de secretos (`SECRET_KEY=`, `password=`, `postgres://`) sin valores reales.
Luego dime qué partes debo entender bien para la defensa.
