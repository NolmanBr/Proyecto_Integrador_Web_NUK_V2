# Tarea: CHECK 3 — Sesión C: validación, CSRF, límites y XSS

## Contexto
Lee primero CLAUDE.md, docs/01-modelo-de-amenazas.md (sección 5),
docs/02-analisis-de-vulnerabilidades.md y el código de app/.
Las sesiones A (autenticación) y B (reportes y control de acceso) ya están en main.
ESTA es la sesión C: una revisión de endurecimiento de TODAS las entradas de la app.
No agregues funcionalidades nuevas.

Crea la rama feat/check3-c-entradas desde main actualizado.

## Tareas
### 1. Inventario de entradas
Antes de cambiar nada, muéstrame una tabla con TODAS las entradas de la app:
ruta | método | campo (formulario, URL o query string) | validación actual | riesgo.
Incluye parámetros de URL (<id>), filtros de la bandeja (?estado=, ?categoria=, ?page=)
y cabeceras que la app lea.

### 2. CSRF (H-04)
- CSRFProtect activado de forma global (no solo por formulario).
- Toda acción que cambia datos es POST con token: crear reporte, comentar, cambiar estado,
  crear o desactivar usuario, logout. Ninguna acción de cambio por GET.
- Error de CSRF: página genérica 400, sin detalles.

### 3. Validación de entradas (lista blanca)
- Formularios: longitudes y valores permitidos según la sesión B; rechaza lo que no esté
  en la lista (categoría, estado, rol).
- Parámetros de URL: <int:id> en todas las rutas con id.
- Filtros de la bandeja: solo valores de la lista blanca; un valor desconocido se ignora
  (no se pasa a la consulta).
- page: entero positivo con máximo razonable.
- Correo con validación de formato; texto libre recortado (strip) y con longitud máxima.

### 4. Inyección (A05)
- Confirma que todas las consultas usan el ORM o parámetros. Busca y elimina cualquier
  `text(`, `execute(`, f-string o concatenación con SQL.
- Los filtros se construyen con filter_by / where del ORM, nunca con texto del usuario.

### 5. XSS (H-05)
- Escape automático de Jinja2 activo en todas las plantillas; PROHIBIDO |safe,
  Markup() sobre datos del usuario y autoescape false.
- La descripción y los comentarios se muestran como texto (saltos de línea con CSS
  white-space: pre-line, no convirtiéndolos en HTML).

### 6. Límites contra abuso (DoS)
- Creación de reportes: máximo 10 por hora por usuario (Flask-Limiter con key por
  usuario autenticado).
- Comentarios: un límite razonable por minuto por usuario; justifícalo.
- MAX_CONTENT_LENGTH de 64 KB para las peticiones.
- Respuesta 429 con página genérica en español.

### 7. Redirecciones
- Si alguna ruta usa ?next= tras el login, solo permite rutas internas (que empiecen con /
  y no con //). Si no existe, no la agregues.

### 8. Búsqueda de texto ?q= (T-07, A05)
- GET /reportes?q= (solo dentro de los reportes del residente) y GET /admin/reportes?q=.
- Busca en el título con ilike, SIEMPRE parametrizado por el ORM, sumado al filtro por dueño
  en la ruta del residente.
- q recortado (strip), máximo 100 caracteres; si es más largo se rechaza o se recorta.
- Escapa los comodines % y _ del texto del usuario (escape en ilike) para que no se usen
  como patrones.
- Pruebas: q=' OR 1=1 -- no devuelve reportes de otros ni causa error 500; q="%" no
  devuelve todo; q de 101 caracteres se maneja sin error; la búsqueda del residente nunca
  incluye reportes ajenos.

## Pruebas (tests/test_entradas.py)
- POST sin token CSRF a crear reporte, cambiar estado y crear usuario → 400.
- Categoría o estado fuera de la lista → rechazado sin guardar nada.
- Título de 1 carácter y descripción de 3000 → rechazados.
- Filtro ?estado=' OR 1=1 -- → se ignora, sin error 500, y no devuelve reportes de otros.
- Descripción con <script>alert(1)</script> → se guarda y se muestra escapada
  (&lt;script&gt;) en la vista del residente y del admin.
- Reporte número 11 en la misma hora → 429.
- ?next=//sitio-externo.example → no redirige fuera.
- Todas las pruebas anteriores siguen pasando.

## Reglas
- Comentarios en el código con la amenaza o hallazgo que mitiga.
- Solo datos ficticios. No modifiques docs/ ni .github/.
- No hagas commit ni push hasta que yo revise.

## Verificación final
- [ ] Tabla de inventario de entradas, con la validación final de cada una.
- [ ] `pytest -v` completo en verde (pega la salida).
- [ ] Archivo:línea de CSRFProtect, de cada límite y de MAX_CONTENT_LENGTH.
- [ ] Búsquedas sin resultados: `|safe`, `Markup(`, `autoescape false`, `text(`, `execute(`.
Luego dime qué partes debo entender bien para la defensa.
