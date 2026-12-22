# Tarea: CHECK 1 — Propuesta y modelo de amenazas (Proyecto integrador, Aplicaciones Seguras, UTP)

## Contexto
Lee primero CLAUDE.md y docs/enunciado.pdf (sección "CHECK 1" y "B. Reglas del proyecto").
Estamos en la fase de DISEÑO: NO escribas código de la aplicación todavía.
El objetivo del check es diseñar la aplicación pensando como atacante, antes de programarla.
Las mitigaciones que definas serán la lista de tareas del check 3, así que deben ser concretas
y verificables en código.

## La aplicación: "PH Reportes"
App web para gestionar incidencias de un edificio en régimen de propiedad horizontal (PH).
- Stack previsto: Python + Flask + SQLAlchemy, PostgreSQL en producción (Render),
  contenedor Docker publicado en GHCR mediante GitHub Actions.
- Roles:
  - Residente: crea reportes, ve y comenta SOLO los suyos.
  - Administrador: ve todos los reportes, cambia el estado, comenta, crea y desactiva usuarios.
- Flujo: residente crea reporte (abierto) → admin revisa → en proceso (admin cambia estado
  y comenta) → residente da seguimiento → admin cierra con la solución. Los reportes no se
  borran, se cierran.
- No hay autorregistro: las cuentas las crea el administrador.
- Datos: nombre, número de apartamento, teléfono, correo, hash de contraseña, rol,
  reportes (título, categoría, descripción, estado, fechas) y comentarios.
  TODOS los datos son ficticios.
- Componentes adicionales: sesión por cookie, logs de eventos de seguridad, endpoint /health,
  alertas por correo, pipeline de GitHub Actions, imagen en GHCR, despliegue en Render.

## Entregable
Crea la rama docs/check-1 y el archivo docs/01-modelo-de-amenazas.md, en español,
con EXACTAMENTE estas secciones:

### 0. Resumen para la plataforma
- Nombre de la aplicación.
- Descripción de 2 a 3 líneas (este texto se copia tal cual en la entrega).

### 1. Descripción de la aplicación
- Propósito y problema que resuelve.
- Tipos de usuario y roles, con una tabla de permisos
  (acción × residente × administrador), incluyendo lo que cada rol NO puede hacer.
- Qué datos maneja y por qué merecen protección.
- Supuestos y fuera de alcance (por ejemplo: sin pagos, sin subida de archivos, sin autorregistro).

### 2. Activos y criticidad
Tabla: ID (A-01…), activo, tipo (dato / componente / credencial), criticidad (alta/media/baja),
justificación en términos de confidencialidad, integridad y disponibilidad.
Incluye al menos: hashes de contraseñas, datos personales de residentes, reportes y comentarios,
cookie/clave de sesión (SECRET_KEY), credenciales de la base de datos, cuenta de administrador,
token de GitHub/GHCR, variables de entorno de Render, logs, imagen del contenedor, código fuente.

### 3. Diagrama de flujo de datos (DFD) con fronteras de confianza
- Elementos: entidades externas (Residente, Administrador, Desarrollador, servicio de correo),
  procesos (app Flask: autenticación, gestión de reportes, administración), almacenes de datos
  (base de datos, logs) y la cadena de entrega (GitHub → Actions → GHCR → Render).
- Numera cada flujo de datos (F1, F2…) y descríbelo en una tabla: origen, destino, dato, protocolo.
- Marca las fronteras de confianza y descríbelas, como mínimo:
  TB1 Internet ↔ aplicación (HTTPS en Render), TB2 aplicación ↔ base de datos,
  TB3 desarrollo/CI ↔ producción, TB4 frontera lógica residente ↔ administrador.
- Escribe el DFD en Mermaid dentro del .md Y genera la imagen docs/img/dfd.png
  (la guía exige el DFD como imagen). Para exportarlo usa @mermaid-js/mermaid-cli con npx;
  si no se puede, deja el archivo docs/img/dfd.mmd y dime cómo exportarlo yo.
  Inserta la imagen en el .md con ![DFD](img/dfd.png).

### 4. Matriz STRIDE
- MÍNIMO 12 amenazas y AL MENOS 2 por cada categoría S, T, R, I, D, E
  (la guía pide al menos una; dos nos dan margen).
- Columnas: ID (T-01…), categoría STRIDE, amenaza (escenario concreto de ataque),
  elemento del DFD o flujo afectado, activo afectado, mitigación concreta,
  check donde se implementa (3 = código, 5 = pipeline, 6 = nube, 7 = monitoreo).
- Las mitigaciones deben ser específicas y verificables, por ejemplo
  "contraseñas con Argon2id", "límite de 5 intentos por minuto en /login",
  "verificar reporte.usuario_id == usuario_actual.id en el servidor, si no, 404".
  Nada genérico como "usar buenas prácticas".
- Deben aparecer obligatoriamente:
  - Fuerza bruta o credential stuffing contra el login del administrador.
  - Robo o fijación de sesión (cookie sin HttpOnly/Secure/SameSite).
  - IDOR: un residente cambia el id en /reportes/<id> y ve el reporte de otro.
  - Un residente que intenta cambiar el estado de su reporte enviando la petición a mano.
  - Un residente que crea un reporte a nombre de otro manipulando un campo del formulario.
  - Inyección SQL en filtros o búsqueda, y XSS en la descripción o los comentarios.
  - CSRF en cambiar estado o crear usuario.
  - Repudio: el admin o un residente niega una acción por falta de logs.
  - Mensajes de error que revelan si un usuario existe o muestran el stack trace.
  - Flood de reportes o de peticiones (DoS).
  - Secreto filtrado en el repositorio (SECRET_KEY, credenciales de BD, tokens).
  - Dependencia maliciosa o inventada (slopsquatting) o imagen vulnerable.
  - Escalada de privilegios: un residente accede a rutas /admin.
  - Cambio no autorizado que llega a producción saltándose el pipeline.

### 5. Lista de tareas para el check 3
A partir de las mitigaciones con "check 3", genera una lista de casillas (- [ ]) agrupada por
control (autenticación, sesiones, control de acceso, validación, CSRF y límite de intentos,
errores y secretos, logs), cada una referenciando sus IDs de amenaza (por ejemplo, T-03, T-07).

### 6. Riesgos aceptados o residuales
2 o 3 riesgos que no mitigaremos del todo en este proyecto y por qué
(por ejemplo, el plan gratuito de Render, sin MFA).

## Reglas
- Español, Markdown limpio, tablas legibles en GitHub.
- Solo datos ficticios. No escribas secretos, tokens ni valores reales de variables de entorno.
- No inventes herramientas ni paquetes: si mencionas alguno, debe ser real y oficial.
- No modifiques ningún otro archivo salvo docs/01-modelo-de-amenazas.md, docs/img/
  y, si hace falta, un README breve en docs/.
- No hagas commit ni push hasta que yo revise.

## Verificación final (hazla tú antes de entregarme)
Al terminar, muéstrame esta lista marcada, con evidencia de cada punto:
- [ ] Sección 0 con nombre y descripción de 2 a 3 líneas.
- [ ] Propósito, tipos de usuario, roles y datos descritos.
- [ ] Tabla de activos con criticidad y justificación.
- [ ] DFD con fronteras de confianza, como imagen en docs/img/dfd.png y enlazado en el .md.
- [ ] Matriz STRIDE: total de amenazas (≥12) y conteo por categoría (≥1 por S, T, R, I, D, E).
- [ ] Cada amenaza tiene una mitigación concreta y un check asignado.
- [ ] Lista de tareas del check 3 generada a partir de la matriz.
- [ ] Ningún secreto ni dato real en los archivos.
Luego dime qué partes debería revisar yo con más cuidado y por qué.