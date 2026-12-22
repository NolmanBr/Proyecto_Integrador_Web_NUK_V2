# Tarea: CHECK 3 — Sesión D: errores, secretos, registro de eventos y revisión final

## Contexto
Lee primero CLAUDE.md, docs/01-modelo-de-amenazas.md (sección 5) y
docs/02-analisis-de-vulnerabilidades.md (H-06, H-07, H-08, H-10) y el código de app/.
Las sesiones A, B y C ya están en main. ESTA es la sesión D: manejo de errores,
secretos, registro de eventos de seguridad y una revisión completa contra la lista
de tareas del check 3.

Crea la rama feat/check3-d-errores desde main actualizado.

## Tareas
### 1. Errores sin detalles internos (H-08, CWE-209)
- Manejadores para 400, 403, 404, 405, 413, 429 y 500 con plantillas genéricas en español,
  sin stack trace, rutas de archivos, versiones ni consultas.
- DEBUG apagado en producción; verifica que no haya otra forma de activarlo.
- La cabecera Server o similares no deben revelar versiones si la app las controla.

### 2. Fallo cerrado (T-27)
- Prohibido `except: pass` y `except Exception: pass`. Cualquier error en un control de
  seguridad (sesión, rol, verificación de dueño) termina en denegar, nunca en permitir.
- Si falla la base de datos durante el login, se responde error genérico y NO se inicia sesión.

### 3. Secretos y despliegue (H-06, T-29)
- Revisa que ningún secreto tenga valor por defecto en el código.
- Prepara el arranque de producción: gunicorn con 1 worker (T-28) en un comentario o en
  un archivo de configuración, listo para el Dockerfile del check 5. No crees todavía
  el Dockerfile ni .github/.
- Busca en TODO el repo e historial de git patrones de secretos (SECRET_KEY=, password=,
  postgres://, ghp_, token) y repórtame lo que encuentres.

### 4. Registro de eventos de seguridad (H-10, CWE-778)
- Módulo app/logging_seguridad.py que escriba a stdout (Render lo recoge) en formato
  de una línea por evento: fecha ISO, evento, usuario_id (no correo), IP, ruta, resultado.
- Eventos mínimos: login_exitoso, login_fallido, cuenta_bloqueada, logout, acceso_denegado
  (403), recurso_no_encontrado_ajeno (404 de obtener_reporte_propio), cambio_estado,
  usuario_creado, usuario_desactivado, limite_excedido (429), csrf_invalido.
- NUNCA registrar: contraseñas, hashes, tokens CSRF, cookies, contenido de reportes,
  teléfonos ni correos completos. Si hace falta identificar un intento fallido con un
  correo inexistente, regístralo enmascarado (r***@example.com).
- Protege contra inyección en logs: elimina saltos de línea y caracteres de control de
  los valores que vienen del usuario.

### 5. Revisión completa del check 3
Recorre la sección 5 de docs/01-modelo-de-amenazas.md casilla por casilla y muéstrame una
tabla: tarea | T-xx / H-xx | estado (hecho / pendiente) | archivo:línea | prueba que lo verifica.
Implementa las tareas pendientes que correspondan al código del check 3. Las que sean
de otros checks (pipeline, nube, monitoreo) márcalas como "check 5/6/7", no las hagas.

### 6. Requisitos del enunciado (sección CHECK 3)
Confirma uno por uno, con archivo:línea:
- Argon2id o bcrypt.
- Cookie HttpOnly, Secure, SameSite y cierre de sesión real.
- Control de acceso en el servidor por rol y por objeto.
- Validación de entradas y ORM.
- CSRF y límite de intentos.
- Errores sin detalles internos y secretos solo en variables de entorno.

## Pruebas (tests/test_errores_logs.py)
- Forzar un 500 en modo de pruebas → la respuesta no contiene "Traceback" ni rutas.
- 404 y 403 con la plantilla genérica.
- Un login fallido genera la línea login_fallido y la línea NO contiene la contraseña enviada.
- Un intento de IDOR genera recurso_no_encontrado_ajeno.
- Un valor con salto de línea en el correo no rompe la línea del log.
- Todas las pruebas anteriores siguen pasando.

## Reglas
- Solo datos ficticios. No modifiques docs/ ni .github/.
- No hagas commit ni push hasta que yo revise.

## Verificación final
- [ ] `pytest -v` completo en verde (pega la salida y el total de pruebas).
- [ ] Tabla de revisión de la sección 5 con todo lo del check 3 en "hecho".
- [ ] Tabla de los 6 requisitos del enunciado con archivo:línea.
- [ ] Búsqueda de secretos en el repo y en el historial: resultado.
- [ ] Búsqueda de `except: pass`, `except Exception: pass`, `debug=True`: sin resultados.
Luego dime qué partes debo entender bien para la defensa.
