# Check 1 — Propuesta y modelo de amenazas

**Aplicación:** NUK Expedientes *(nombre provisional, cámbienlo si quieren)*
**Equipo:** _(nombres de los integrantes)_
**Stack previsto:** Python + Flask, ORM (SQLAlchemy), PostgreSQL o SQLite, contenedor Docker, despliegue en Render.

---

## 1. Descripción de la aplicación

NUK Expedientes es una aplicación web para gestionar expedientes académicos ficticios: los estudiantes consultan sus cursos y calificaciones, los docentes califican a los estudiantes de los cursos que dictan, y el administrador gestiona usuarios, cursos y asignaciones. Maneja notas y datos personales (todos ficticios), por lo que exige control de acceso estricto por rol y por objeto.

### Roles y permisos

| Acción | Estudiante | Docente | Administrador |
|---|---|---|---|
| Iniciar y cerrar sesión | Sí | Sí | Sí |
| Ver su propio expediente y notas | Sí | No aplica | Sí (solo lectura) |
| Ver expedientes de otros estudiantes | **No** | Solo de sus cursos | Sí |
| Registrar o modificar notas | **No** | Solo en sus cursos | **No** |
| Crear, desactivar usuarios y asignar roles | **No** | **No** | Sí |
| Crear cursos y asignar docentes | **No** | **No** | Sí |
| Consultar el log de auditoría | **No** | **No** | Sí |

> Regla de diseño: el administrador **no califica**. Separar funciones reduce el impacto de una cuenta comprometida.

---

## 2. Activos y criticidad

| ID | Activo | Tipo | Criticidad | Por qué importa |
|---|---|---|---|---|
| A1 | Credenciales (hashes de contraseña) | Dato | Crítica | Su robo permite suplantar a cualquier usuario |
| A2 | Notas y expedientes académicos | Dato | Alta | Integridad y confidencialidad del núcleo del negocio |
| A3 | Datos personales ficticios (nombre, correo, ID) | Dato | Alta | Aunque sean ficticios, se tratan como reales |
| A4 | Sesiones (cookies) | Credencial | Alta | Robarlas equivale a robar la identidad |
| A5 | Secretos (SECRET_KEY, URL de BD, tokens de Render y GHCR) | Credencial | Crítica | Dan control del sistema y del despliegue |
| A6 | Base de datos | Componente | Crítica | Concentra A1, A2 y A3 |
| A7 | Logs de auditoría | Dato | Media | Sirven de evidencia y para detección |
| A8 | Código, pipeline e imagen del contenedor | Componente | Alta | Un cambio malicioso llega a producción |
| A9 | Disponibilidad del servicio (URL pública) | Servicio | Media | Se necesita para la demo y la calificación |

---

## 3. Diagrama de flujo de datos (DFD)

![DFD de NUK Expedientes](Images/dfd.svg)

### Fronteras de confianza

| Frontera | Separa | Riesgo principal |
|---|---|---|
| FC1 | Navegador del usuario (Internet) ↔ aplicación | Todo lo que llega es no confiable: se valida en el servidor |
| FC2 | Aplicación ↔ servicios de datos | Inyección y acceso indebido a la BD |
| FC3 | Servicios de datos (BD, logs) | Exposición de datos en reposo |
| FC4 | GitHub (CI/CD, GHCR) ↔ Render | Cadena de suministro: lo que se despliega debe ser lo aprobado |

---

## 4. Matriz STRIDE

Riesgo: **A** = alto, **M** = medio. Cada mitigación se convierte en una tarea del Check 3.

| ID | STRIDE | Elemento | Amenaza | Riesgo | Mitigación |
|---|---|---|---|---|---|
| T01 | **S**poofing | P1 / F1 | Fuerza bruta o *credential stuffing* contra el login para suplantar a un docente o administrador | A | Límite de 5 intentos por minuto por IP y por cuenta, contraseñas con política mínima, hash Argon2id, registro de fallos |
| T02 | **S**poofing | P1 / F2 | Robo o fijación de la cookie de sesión (XSS, red insegura) | A | Cookie `HttpOnly`, `Secure`, `SameSite=Lax`; regenerar sesión al iniciar; expiración corta; solo HTTPS; cierre de sesión que invalida la sesión en el servidor |
| T03 | **T**ampering | P2 / F5 | Inyección SQL que altera o extrae notas | A | Consultas parametrizadas con ORM, validación de entradas con lista permitida, usuario de BD con privilegios mínimos |
| T04 | **T**ampering | P2 / F3 | Un docente modifica notas de un curso que no dicta cambiando el id en la petición (IDOR de escritura) | A | Verificar en el servidor que el curso pertenece al docente en cada operación; pruebas automáticas de acceso entre cursos |
| T05 | **T**ampering | FC4 / F8 | Dependencia o paquete malicioso (incluido uno inventado por un agente de IA, *slopsquatting*) o imagen alterada llega a producción | A | Verificar cada paquete, `pip-audit`, Dependabot, SBOM, Actions fijadas por SHA, imagen escaneada con Trivy, desplegar la imagen exacta aprobada |
| T06 | **R**epudiation | P2 / P3 | Un docente niega haber cambiado una nota porque no hay registro | M | Log de auditoría con usuario, acción, objeto, valor anterior y nuevo, y marca de tiempo (sin datos sensibles) |
| T07 | **R**epudiation | P2 / P3 | Un administrador cambia roles o desactiva cuentas sin dejar rastro | M | Auditar toda acción administrativa; logs de solo adición; alertas ante cambios de rol |
| T08 | **I**nfo. disclosure | P2 / F3 | Un estudiante lee el expediente de otro cambiando el id en la URL (IDOR de lectura) | A | Autorización por objeto en el servidor, ids no secuenciales cuando sea posible, pruebas de acceso horizontal |
| T09 | **I**nfo. disclosure | P1, P2 | Errores con detalles internos (trazas, consultas SQL) por modo debug activo | M | `DEBUG=False`, manejadores de error genéricos, detalles solo en logs internos |
| T10 | **I**nfo. disclosure | FC4 | Secreto publicado en el repositorio o pegado en el chat de un agente de IA | A | Secretos solo en variables de entorno, `.gitignore` con `.env`, Gitleaks en el pipeline, rotación inmediata si ocurre |
| T11 | **I**nfo. disclosure | P1 / F2 | Enumeración de usuarios por mensajes de login distintos o por diferencias de tiempo de respuesta | M | Mensaje único «credenciales inválidas», tiempos de respuesta homogéneos, límite de intentos |
| T12 | **D**oS | P1 / P2 | Inundación de peticiones o login masivo que agota el servicio | M | Límite de tasa, tamaño máximo de petición, paginación con tope, monitoreo y alertas |
| T13 | **E**levation of privilege | P2 / F3 | Un estudiante accede a rutas de docente o administrador (por ejemplo `/admin`) | A | Control de acceso por rol en el servidor (decoradores), denegar por defecto, pruebas por rol |
| T14 | **E**levation of privilege | P2 / F3 | *Mass assignment*: enviar un campo `rol=admin` al editar el perfil | A | Esquemas de entrada con lista de campos permitidos, el rol nunca se toma del cliente |
| T15 | **E**levation of privilege | P1 / F1 | CSRF: una página externa hace que un administrador autenticado ejecute acciones sin saberlo | M | Token CSRF en formularios y peticiones que cambian estado, `SameSite`, verificación de `Origin` |

**Cobertura STRIDE:** S (2), T (3), R (2), I (4), D (1), E (3). Total: 15 amenazas, al menos una por categoría.

---

## 5. Supuestos y alcance

- Solo se usan datos ficticios; no hay datos personales reales.
- Las pruebas de ataque se hacen únicamente contra la aplicación del equipo.
- Render se encarga del sistema operativo anfitrión, la red y el TLS; el equipo, de la imagen, el código, los datos, las identidades y los secretos (se detalla en el Check 6).
- Fuera de alcance: recuperación de contraseña por correo y autenticación multifactor (se mencionarán como riesgos abiertos en el informe final).
