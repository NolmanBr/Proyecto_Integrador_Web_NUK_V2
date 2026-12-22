# Tarea: CHECK 3 — Sesión B: reportes, administración y control de acceso

## Contexto
Lee primero CLAUDE.md, docs/01-modelo-de-amenazas.md (secciones 1 y 5),
docs/02-analisis-de-vulnerabilidades.md (H-01, H-02 y relacionados) y el código existente en app/.
La sesión A (estructura y autenticación) ya está en main. ESTA es la sesión B:
funcionalidad de reportes y administración con control de acceso en el servidor,
por rol Y por objeto. No reimplementes la autenticación.

Crea la rama feat/check3-b-acceso desde main actualizado.

## Flujo de la aplicación
Residente crea reporte (abierto) → administrador revisa → en proceso (admin cambia estado y
comenta) → residente da seguimiento y comenta → admin cierra con la solución.
Los reportes NO se borran: se cierran.

## Permisos (la tabla de la sección 1 del check 1 manda; si hay diferencias, avísame)
| Acción | Residente | Administrador |
|---|---|---|
| Crear reporte | Sí | No |
| Ver reportes | Solo los suyos | Todos |
| Comentar | Solo en los suyos | En todos |
| Cambiar estado / registrar solución | No | Sí |
| Crear o desactivar usuarios | No | Sí |
| Borrar reportes | No | No |

## Rutas a implementar
Residente (blueprint reportes):
- GET /reportes: lista SOLO los reportes del usuario actual.
- GET y POST /reportes/nuevo: crear reporte.
- GET /reportes/<id>: detalle con comentarios.
- POST /reportes/<id>/comentarios: agregar comentario.

Administrador (blueprint admin, prefijo /admin):
- GET /admin/reportes: bandeja con filtros por estado y categoría.
- GET /admin/reportes/<id>: detalle.
- POST /admin/reportes/<id>/estado: cambiar estado (y solución al cerrar).
- POST /admin/reportes/<id>/comentarios: comentar.
- GET /admin/usuarios, POST /admin/usuarios (crear), POST /admin/usuarios/<id>/desactivar.

## Requisitos de seguridad
### Control de acceso por rol (H-02, T-xx de elevación)
- Decorador `@rol_requerido("admin")` en app/decorators.py, aplicado a TODO el blueprint
  admin (before_request) además de cada ruta. Un residente que entra a /admin recibe 403.
- Denegar por defecto: toda ruta exige login salvo /login (y /health en el futuro).

### Control de acceso por objeto (H-01, IDOR)
- Función única `obtener_reporte_propio(id)` que filtra por id Y usuario_id del usuario actual
  en la MISMA consulta. Si no existe o no es suyo, responde 404 (no 403), para no revelar
  que el reporte existe.
- Aplica la misma verificación al comentar.

### Integridad de los datos
- El autor del reporte y del comentario se toma SIEMPRE de current_user, nunca de un campo
  del formulario (aunque el formulario lo envíe, se ignora).
- El residente no puede cambiar estado ni solución: esos campos no existen en sus formularios
  y el servidor no los acepta en sus rutas.
- Transiciones de estado válidas solo: abierto → en_proceso → cerrado. Cerrado es final.
  Al cerrar, la solución es obligatoria.
- El admin no puede desactivarse a sí mismo ni dejar el sistema sin administradores activos.
- Un usuario desactivado no puede iniciar sesión y su sesión activa deja de ser válida.

### Formularios
- Todos con Flask-WTF (CSRF incluido). Validación de longitudes y valores permitidos:
  titulo 5–120, descripcion 10–2000, comentario 1–1000,
  categoria en lista cerrada (plomeria, electricidad, ruido, areas_comunes, seguridad, otro).
- Jinja2 con escape automático; PROHIBIDO |safe.

### Paginación
- Listas paginadas (20 por página) para que la bandeja no cargue todo de una vez.

## Pruebas (tests/test_control_acceso.py y tests/test_reportes.py)
- Residente A no puede ver, por GET /reportes/<id>, el reporte de residente B → 404.
- Residente A no puede comentar en el reporte de B → 404.
- Residente → GET /admin/reportes y POST /admin/reportes/<id>/estado → 403.
- Usuario sin sesión → redirección a /login en todas las rutas protegidas.
- Enviar usuario_id de otro en el formulario de crear reporte no cambia el autor.
- Transición inválida (cerrado → abierto) rechazada; cerrar sin solución rechazado.
- El admin no puede desactivarse a sí mismo.
- Usuario desactivado no puede iniciar sesión.
- Las pruebas de la sesión A siguen pasando.

## Reglas
- Comentarios en el código con la amenaza o hallazgo que mitiga (`# H-01 IDOR: ...`).
- Solo datos ficticios. No modifiques docs/ ni .github/.
- No hagas commit ni push hasta que yo revise.

## Verificación final
- [ ] `pytest -v` completo en verde (pega la salida).
- [ ] Demostración manual en local: dos residentes de prueba; el residente A cambia el id
      en la URL al reporte de B y recibe 404. Dime los pasos exactos para repetirla
      en la defensa.
- [ ] Archivo:línea del decorador de rol, de obtener_reporte_propio y de la asignación del
      autor desde current_user.
- [ ] Ninguna consulta SQL armada con texto (busca `text(`, `execute(`, f-strings con SELECT).
- [ ] Ningún `|safe` en las plantillas.
Luego dime qué partes debo entender bien para la defensa.
