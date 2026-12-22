# Check 1 — Propuesta y modelo de amenazas: PH Reportes

> Proyecto integrador · Aplicaciones Seguras · UTP
> Fase de diseño: este documento se escribe **antes** de programar. Todos los datos mencionados son ficticios.

---

## 0. Resumen para la plataforma

**Nombre de la aplicación:** PH Reportes

**Descripción:**
PH Reportes es una aplicación web para gestionar las incidencias de un edificio en régimen de propiedad horizontal.
Los residentes reportan problemas (plomería, electricidad, áreas comunes, seguridad) y dan seguimiento solo a sus propios reportes,
mientras la administración los revisa, cambia su estado, comenta y los cierra con la solución aplicada.

---

## 1. Descripción de la aplicación

### 1.1 Propósito y problema que resuelve

En muchos edificios en PH las incidencias se reportan por WhatsApp, por notas en portería o de palabra. Eso produce
reportes perdidos, sin fecha ni responsable, y ninguna forma de saber en qué estado está un problema.
PH Reportes centraliza las incidencias en un solo lugar, con un flujo claro y trazable:

```
Residente crea reporte (abierto) → Admin revisa → En proceso (admin cambia estado y comenta)
→ Residente da seguimiento y comenta → Admin cierra con la solución (cerrado)
```

Los reportes **no se borran, se cierran**: el historial queda como evidencia.

### 1.2 Tipos de usuario y roles

| Rol | Quién es | Cómo obtiene la cuenta |
|---|---|---|
| **Residente** | Propietario o inquilino de un apartamento | La crea el administrador (no hay autorregistro) |
| **Administrador** | Administración del PH | Cuenta inicial creada al desplegar; las demás las crea otro administrador |

**Tabla de permisos (acción × rol)** — todos los permisos se verifican en el servidor, no en la interfaz:

| Acción | Residente | Administrador |
|---|:---:|:---:|
| Iniciar y cerrar sesión | Sí | Sí |
| Crear un reporte | Sí (siempre a su propio nombre) | No (no es su función; los reportes los originan los residentes) |
| Ver la lista de reportes | Solo los suyos | Todos |
| Ver el detalle de un reporte | Solo los suyos (`/reportes/<id>`; uno ajeno responde 404) | Todos (`/admin/reportes/<id>`) |
| Comentar un reporte | Solo en los suyos | En cualquiera |
| Filtrar reportes por estado y categoría | Solo dentro de los suyos (`GET /reportes?estado=&categoria=`) | Sobre todos (`GET /admin/reportes?estado=&categoria=`) |
| Cambiar el estado de un reporte | **No** | Sí |
| Cerrar un reporte con la solución | **No** | Sí |
| Editar o borrar un reporte o comentario ajeno | **No** | **No** |
| Borrar un reporte | **No** | **No** (los reportes se cierran, no se borran) |
| Crear usuarios | **No** | Sí |
| Desactivar usuarios | **No** | Sí (no puede desactivarse a sí mismo) |
| Cambiar el rol de un usuario | **No** | Solo al crearlo |
| Ver datos personales de otros residentes | **No** | Sí (solo los necesarios para atender el reporte) |
| Acceder a rutas `/admin/*` | **No** (403) | Sí |
| Acceder a rutas `/reportes/*` | Sí (solo sus reportes) | **No** (403); ve los reportes en `/admin/reportes/<id>` |

### 1.3 Datos que maneja y por qué merecen protección

| Dato | Ejemplo ficticio | Por qué protegerlo |
|---|---|---|
| Nombre completo | "Ana Pérez" | Dato personal identificable |
| Número de apartamento | "12-B" | Combinado con el nombre revela dónde vive una persona (riesgo físico) |
| Teléfono | "6000-0000" | Dato de contacto; permite acoso o *phishing* dirigido |
| Correo electrónico | `residente1@example.com` | Identificador de inicio de sesión; base para *credential stuffing* |
| Hash de contraseña | (Argon2id) | Si se filtra permite ataques de fuerza bruta fuera de línea |
| Rol | residente / administrador | Su manipulación da escalada de privilegios |
| Reportes (título, categoría, descripción, estado, fechas) | "Fuga en el baño" | Pueden revelar ausencias, problemas de seguridad del edificio o conflictos entre vecinos |
| Comentarios | "Técnico irá el lunes" | Igual que los reportes; además son evidencia de lo acordado |
| Logs de eventos de seguridad | `login_fallido usuario_id=7` | Evidencia de incidentes; su alteración impide investigar |

Los datos personales de residentes están protegidos además por la normativa panameña de protección de datos personales
(Ley 81 de 2019), aunque en este proyecto **todos los datos son ficticios**.

### 1.4 Supuestos y fuera de alcance

**Supuestos**

- La app corre en Render detrás de HTTPS gestionado por la plataforma.
- La base de datos es PostgreSQL gestionado por Render y solo la app se conecta a ella.
- Los secretos de la app (`SECRET_KEY`, cadena de conexión) viven solo como variables de entorno de Render; los del pipeline (`SONAR_TOKEN`, `RENDER_DEPLOY_HOOK`) como secretos de GitHub.
- Las alertas por correo son las notificaciones de GitHub por workflows fallidos (paso 8.6 de la guía); la app no envía correos.
- Hay al menos dos cuentas de administrador para no depender de una sola.
- Los usuarios acceden desde un navegador moderno.

**Fuera de alcance**

- Pagos, cuotas de mantenimiento o cualquier dato financiero.
- Subida de archivos o fotos en los reportes.
- Autorregistro y recuperación de contraseña por correo (el administrador restablece contraseñas).
- Autenticación multifactor (ver riesgos aceptados, sección 6).
- Aplicación móvil, API pública o integraciones con terceros.
- Notificaciones a residentes por correo o SMS.

---

## 2. Activos y criticidad

C = confidencialidad, I = integridad, D = disponibilidad.

| ID | Activo | Tipo | Criticidad | Justificación (C / I / D) |
|---|---|---|---|---|
| A-01 | Hashes de contraseñas | Dato | Alta | **C:** su filtración permite fuerza bruta fuera de línea y reutilización en otros sitios. **I:** cambiar un hash equivale a tomar la cuenta. |
| A-02 | Datos personales de residentes (nombre, apartamento, teléfono, correo) | Dato | Alta | **C:** dato personal identificable que revela dónde vive cada persona. **I:** un correo alterado redirige el acceso o la comunicación. |
| A-03 | Reportes y comentarios | Dato | Media | **C:** revelan problemas del edificio y de los residentes. **I:** un estado o comentario falso rompe la trazabilidad. **D:** sin ellos no hay servicio. |
| A-04 | Cookie de sesión y `SECRET_KEY` de Flask | Credencial | Alta | **C:** quien conoce la `SECRET_KEY` puede firmar cookies y suplantar a cualquier usuario, incluido el admin. **I:** la cookie firmada es lo que prueba la identidad en cada petición. |
| A-05 | Credenciales de la base de datos (`DATABASE_URL`) | Credencial | Alta | **C/I/D:** acceso directo a todos los datos, sin pasar por los controles de la app; permite leer, alterar o borrar todo. |
| A-06 | Cuenta de administrador | Credencial | Alta | **C/I:** ve todos los datos personales, cambia estados y crea usuarios. Es el objetivo principal de un atacante. |
| A-07 | Token de GitHub / GHCR (`GITHUB_TOKEN`, PAT) | Credencial | Alta | **I:** permite publicar una imagen maliciosa o modificar workflows, que luego llegan a producción. |
| A-08 | Variables de entorno de Render | Credencial | Alta | **C:** concentran A-04 y A-05 en un solo lugar. |
| A-09 | Deploy Hook de Render (`RENDER_DEPLOY_HOOK`) | Credencial | Alta | **I:** es una URL que despliega el servicio con un POST: quien la tenga puede poner en producción cualquier imagen saltándose la aprobación. Se guarda solo como secreto del entorno `production`. |
| A-10 | Cuentas de GitHub de los integrantes | Credencial | Alta | **I:** aprueban pull requests y despliegues en `production`, y administran el ruleset. **D:** reciben las alertas de monitoreo por correo; si se pierden, nadie se entera de una caída. |
| A-11 | Logs de eventos de seguridad | Dato | Media | **I:** son la evidencia contra el repudio y para investigar incidentes. **C:** no deben contener contraseñas, hashes, cookies ni datos personales. **D:** sin logs no hay detección. |
| A-12 | Imagen del contenedor en GHCR | Componente | Alta | **I:** es exactamente lo que corre en producción; una imagen alterada o con dependencias vulnerables compromete todo. |
| A-13 | Código fuente y workflows (repositorio GitHub) | Componente | Media | **I:** un cambio malicioso en código o en `.github/workflows/` llega a producción. **C:** el repo es público, así que **nunca** debe contener secretos. |
| A-14 | Aplicación en producción (servicio en Render + `/health`) | Componente | Media | **D:** si cae, nadie puede reportar ni dar seguimiento. **I:** su configuración (debug apagado, HTTPS) sostiene los demás controles. |

---

## 3. Diagrama de flujo de datos (DFD) con fronteras de confianza

### 3.1 Diagrama

![DFD](img/dfd.png)

Fuente editable: [`img/dfd.mmd`](img/dfd.mmd). La misma definición en Mermaid (GitHub la muestra como diagrama):

```mermaid
flowchart LR
    subgraph INTERNET["Internet - zona no confiable"]
        RES(["Residente"])
        ADM(["Administrador"])
        MAIL(["Servicio de correo"])
    end

    subgraph DEVCI["TB3 - Desarrollo y CI"]
        DEV(["Desarrollador"])
        GH["Repositorio GitHub"]
        GHA["GitHub Actions"]
        GHCR["GHCR - registro de imagenes"]
    end

    subgraph RENDER["Produccion en Render - TB1: HTTPS"]
        subgraph APP["App Flask - contenedor"]
            subgraph ZRES["Zona autenticada"]
                P1(("P1 Autenticacion"))
                P2(("P2 Gestion de reportes"))
            end
            subgraph ZADM["TB4 - Zona solo administrador"]
                P3(("P3 Administracion"))
            end
            P4(("P4 /health"))
        end
        subgraph DATOS["TB2 - Capa de datos"]
            D1[("D1 PostgreSQL")]
            D2[("D2 Logs de seguridad")]
        end
    end

    RES -- "F1: credenciales" --> P1
    ADM -- "F2: credenciales admin" --> P1
    P1 -- "F3: cookie de sesion" --> RES
    RES -- "F4: crear, ver y comentar sus reportes" --> P2
    ADM -- "F5: cambiar estado, comentar, gestionar usuarios" --> P3
    P1 -- "F6: buscar usuario y hash" --> D1
    P2 -- "F7: reportes y comentarios" --> D1
    P3 -- "F8: usuarios y estados" --> D1
    APP -- "F9: eventos de seguridad" --> D2
    DEV -- "F10: push y pull request" --> GH
    GH -- "F11: dispara workflow" --> GHA
    GHA -- "F12: publica imagen" --> GHCR
    GHA -- "F13: POST al Deploy Hook con imgURL del SHA aprobado" --> RENDER
    GHCR -- "F14: Render descarga la imagen publica del SHA" --> APP
    GHA -- "F15: monitoreo cada 6 h: /health y cabeceras" --> P4
    GHCR -- "F16: imagen :produccion para reescaneo Trivy" --> GHA
    GHA -- "F17: notificacion de workflow fallido" --> MAIL
    MAIL -- "F18: correo de alerta" --> DEV
```

**Elementos del DFD**

| Tipo | Elementos |
|---|---|
| Entidades externas | Residente, Administrador, Desarrollador, Servicio de correo (notificaciones de GitHub) |
| Procesos | P1 Autenticación (login, logout, sesión) · P2 Gestión de reportes (crear, listar, ver, comentar) · P3 Administración (cambiar estado, cerrar, crear y desactivar usuarios) · P4 `/health` |
| Almacenes de datos | D1 PostgreSQL (usuarios, reportes, comentarios, historial de estados) · D2 Logs de eventos de seguridad (salida estándar del contenedor recogida por Render) |
| Cadena de entrega | Repositorio GitHub → GitHub Actions (`pipeline.yml`: `sast`, `secretos`, `dependencias`, `imagen`, `publicar`) → GHCR → Render, según los pasos 1 a 7 de la guía «Del commit a producción»; el monitoreo vive aparte en `monitoreo.yml` (paso 8) |

### 3.2 Flujos de datos

| Flujo | Origen | Destino | Dato | Protocolo |
|---|---|---|---|---|
| F1 | Residente | P1 Autenticación | Correo y contraseña | HTTPS (POST `/login`) |
| F2 | Administrador | P1 Autenticación | Correo y contraseña de admin | HTTPS (POST `/login`) |
| F3 | P1 Autenticación | Residente / Administrador | Cookie de sesión firmada | HTTPS (`Set-Cookie`) |
| F4 | Residente | P2 Gestión de reportes | Título, categoría, descripción, comentarios, filtros de búsqueda, cookie y token CSRF | HTTPS (GET/POST `/reportes...`) |
| F5 | Administrador | P3 Administración | Nuevo estado, solución, comentarios, datos de usuario nuevo, cookie y token CSRF | HTTPS (GET/POST `/admin/...`) |
| F6 | P1 Autenticación | D1 PostgreSQL | Consulta por correo; devuelve usuario, hash, rol y si está activo | Protocolo PostgreSQL por la red privada de Render (Internal Database URL, misma región); no sale a Internet |
| F7 | P2 Gestión de reportes | D1 PostgreSQL | Reportes y comentarios filtrados por `usuario_id` | Protocolo PostgreSQL (SQLAlchemy, consultas parametrizadas) |
| F8 | P3 Administración | D1 PostgreSQL | Usuarios, estados, historial de cambios | Protocolo PostgreSQL (SQLAlchemy, consultas parametrizadas) |
| F9 | App Flask (P1, P2, P3) | D2 Logs | Eventos de seguridad (tipo, `usuario_id`, IP, fecha UTC) sin datos sensibles; datos del usuario con `%r` | Salida estándar del contenedor → logs de Render |
| F10 | Desarrollador | Repositorio GitHub | Código, workflows, pull requests | HTTPS / SSH (git) |
| F11 | Repositorio GitHub | GitHub Actions | Evento de push o PR a `main` | Interno de GitHub |
| F12 | GitHub Actions | GHCR | Imagen del contenedor y SBOM | HTTPS (registro OCI, `GITHUB_TOKEN`) |
| F13 | GitHub Actions (job `publicar`, entorno `production`) | Render | Orden de desplegar la imagen aprobada: POST al Deploy Hook (secreto de entorno `RENDER_DEPLOY_HOOK`) con `imgURL=ghcr.io/<repo>:<sha-del-commit>`, nunca `latest` | HTTPS (`curl -fsS -X POST`) |
| F14 | GHCR | Render (contenedor de la app) | Imagen del contenedor del SHA indicado en F13; el paquete es público, así que Render la descarga sin credenciales | HTTPS (descarga de imagen del registro) |
| F15 | GitHub Actions (`monitoreo.yml`, cada 6 h y a mano) | App: P4 `/health` y la ruta `/` | Job `disponibilidad`: GET `/health` → `{"status": "ok"}`. Job `cabeceras`: comprueba CSP, `X-Content-Type-Options`, `X-Frame-Options` y HSTS. Render también consulta `/health` en cada despliegue (Health Check Path) | HTTPS (GET) |
| F16 | GHCR | GitHub Actions (`monitoreo.yml`, job `reescaneo`) | Imagen con la etiqueta `produccion`, que Trivy vuelve a escanear con la base de CVE del día | HTTPS (descarga de imagen del registro) |
| F17 | GitHub Actions | Servicio de correo (notificaciones de GitHub) | Aviso de que un workflow falló | Interno de GitHub (Settings → Notifications → Actions → Email, solo fallos) |
| F18 | Servicio de correo | Desarrollador (integrante que creó el `schedule`) | Correo de alerta | SMTP / HTTPS (cliente de correo) |

### 3.3 Fronteras de confianza

| ID | Frontera | Qué separa | Flujos que la cruzan | Qué se controla al cruzarla |
|---|---|---|---|---|
| TB1 | Internet ↔ aplicación (HTTPS en Render) | Navegadores de usuarios (no confiables) y la app | F1, F2, F3, F4, F5, F15 | TLS, autenticación, sesión, CSRF, validación de entradas, límite de intentos |
| TB2 | Aplicación ↔ base de datos y logs | Código de la app y los almacenes D1/D2 | F6, F7, F8, F9 | Credenciales de BD solo en variables de entorno, ORM con consultas parametrizadas, usuario de BD con privilegios mínimos, logs sin datos sensibles |
| TB3 | Desarrollo/CI ↔ producción | Repositorio y pipeline frente a lo que corre en Render | F10, F11, F12, F13, F14, F16 | Ruleset `proteger-main`, revisión por otro integrante, escaneos (SonarQube, Gitleaks, pip-audit, Trivy), entorno `production` con aprobación, Deploy Hook solo como secreto de ese entorno, despliegue de la imagen exacta del SHA aprobado |
| TB4 | Frontera lógica residente ↔ administrador | Dentro de la app: funciones de residente frente a funciones de administrador | F4 frente a F5 | Rol leído de la base de datos en el servidor, verificación por rol en cada ruta `/admin/*` y por objeto (dueño del reporte) |

---

## 4. Matriz STRIDE

Check donde se implementa: **3** = código de la app · **5** = pipeline · **6** = nube (Render) · **7** = monitoreo.

| ID | STRIDE | Amenaza (escenario concreto de ataque) | Elemento / flujo del DFD | Activo afectado | Mitigación concreta y verificable | Check |
|---|---|---|---|---|---|---|
| T-01 | S — Suplantación | Fuerza bruta o *credential stuffing* contra el login del administrador: un script prueba miles de contraseñas o pares filtrados de otros sitios en POST `/login`. | P1, F2 | A-06, A-01 | Flask-Limiter con `"5 per minute"` por IP en POST `/login`; bloqueo temporal de la cuenta 15 min tras 10 fallos consecutivos (contador en BD); contraseñas con Argon2id (`argon2-cffi`) y mínimo 12 caracteres; evento `login_fallido` en los logs de Render, revisado en la simulación de fuerza bruta del check 7. | 3, 7 |
| T-02 | S — Suplantación | Robo de sesión: la cookie viaja sin `Secure` o es legible por JavaScript (sin `HttpOnly`) y un XSS o una red Wi-Fi hostil la captura para reutilizarla. | F3, P1 | A-04, A-06 | `SESSION_COOKIE_HTTPONLY=True`, `SESSION_COOKIE_SECURE=True`, `SESSION_COOKIE_SAMESITE="Lax"`; `PERMANENT_SESSION_LIFETIME` de 30 min; cabecera HSTS (`Strict-Transport-Security: max-age=31536000`). Prueba: inspeccionar `Set-Cookie` en la respuesta del login. | 3 |
| T-03 | S — Suplantación | Fijación de sesión: el atacante logra que la víctima inicie sesión con una sesión preparada por él y luego la reutiliza; o la sesión sigue válida tras "cerrar sesión". | P1, F3 | A-04 | Llamar `session.clear()` antes de `login_user()` en cada login exitoso; Flask-Login con `session_protection = "strong"`; logout real: `logout_user()` + `session.clear()` y ruta de logout solo por POST con token CSRF. | 3 |
| T-04 | S — Suplantación | Falsificación de cookies: con una `SECRET_KEY` débil, por defecto o filtrada, el atacante firma una cookie con `_user_id` del admin. | P1, F3 | A-04, A-06 | `SECRET_KEY` aleatoria de al menos 32 bytes (`secrets.token_hex(32)`), leída solo de `os.environ`; la app se niega a arrancar si no existe; distinta en cada entorno; rotarla invalida todas las sesiones. | 3, 6 |
| T-05 | T — Manipulación | Un residente cambia el estado de su reporte enviando a mano `POST /admin/reportes/<id>/estado` (con curl o editando el HTML). | P3, F5, TB4 | A-03 | Decorador `@rol_requerido("admin")` que verifica `current_user.rol == "admin"` en el servidor y responde 403; el estado nuevo se valida contra la lista blanca `{"abierto", "en_proceso", "cerrado"}` y contra transiciones permitidas (no se reabre un cerrado). Prueba automatizada con cuenta de residente → 403. | 3 |
| T-06 | T — Manipulación | Un residente crea un reporte a nombre de otro añadiendo o modificando un campo oculto `usuario_id` en el formulario. | P2, F4 | A-03 | El formulario (Flask-WTF) no declara `usuario_id`; el servidor asigna siempre `reporte.usuario_id = current_user.id` e ignora cualquier campo no declarado. Prueba: enviar `usuario_id=2` y verificar que el reporte queda con el id del autor. | 3 |
| T-07 | T — Manipulación | Inyección SQL en los filtros o la búsqueda: `GET /reportes?q=' OR 1=1--` o `?estado=...` para leer reportes ajenos o alterar datos. | P2, F7, TB2 | A-03, A-02 | Solo ORM SQLAlchemy con parámetros ligados (`Reporte.titulo.ilike(f"%{q}%")` pasa `q` como parámetro); prohibido `text()` o `execute()` con cadenas concatenadas o f-strings; `estado` y `categoria` validados contra lista blanca; `q` limitado a 100 caracteres. | 3 |
| T-08 | T — Manipulación | XSS almacenado: un residente escribe `<script>...</script>` en la descripción o en un comentario; se ejecuta en el navegador del admin y le roba acciones o datos. | P2, P3, F4, F5 | A-03, A-04, A-06 | Autoescape de Jinja2 activo; prohibido usar el filtro `safe` de Jinja2 o `Markup()` sobre datos de usuario; longitud máxima (descripción 2000, comentario 1000 caracteres); cabeceras del paso 8.1 de la guía en `@app.after_request`: `Content-Security-Policy: default-src 'self'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Strict-Transport-Security: max-age=31536000`; el job `cabeceras` de `monitoreo.yml` falla si alguna desaparece. | 3, 7 |
| T-09 | T — Manipulación | CSRF: el admin, con la sesión abierta, visita una página maliciosa que envía un formulario oculto a `/admin/usuarios` (crear un usuario admin) o a `/admin/reportes/<id>/estado`. | P3, F5 | A-06, A-03 | `CSRFProtect` de Flask-WTF activado globalmente; token en todos los formularios POST; cookie `SameSite=Lax`; ninguna acción que cambie estado se acepta por GET. Prueba: POST sin token → 400. | 3 |
| T-10 | T — Manipulación | Un cambio no autorizado llega a producción saltándose el pipeline: push directo a `main`, workflow modificado en un PR, uso del Deploy Hook fuera del pipeline o despliegue de una etiqueta móvil como `latest`. | F10–F14, TB3 | A-12, A-13, A-09 | Ruleset `proteger-main`: PR obligatorio con 1 aprobación de **otro** integrante, checks `sast`, `secretos`, `dependencias` e `imagen` requeridos, *force push* bloqueado y lista de bypass vacía; `CODEOWNERS` para `/.github/`; entorno `production` con revisor requerido y solo para la rama `main`; job `publicar` solo en push a `main`; `RENDER_DEPLOY_HOOK` como secreto **del entorno** (ningún PR lo lee y nunca se imprime); el despliegue pasa `imgURL` con la etiqueta del SHA del commit aprobado, nunca `latest`; el servicio de Render es de tipo *Existing Image*, sin despliegue automático desde el repositorio. | 5, 6 |
| T-11 | T — Manipulación | Dependencia maliciosa o inventada (*slopsquatting*): un agente de IA sugiere un paquete inexistente que un atacante registró en PyPI; o la imagen base trae CVE críticos. | F10, F12, A-12 | A-12, A-13 | Verificar cada paquete en pypi.org (autor, repositorio, actividad) antes de añadirlo; `requirements.txt` con versiones fijadas; `pip-audit` en el pipeline que falla con vulnerabilidades conocidas; Dependabot para `pip`, `github-actions` y `docker`; Trivy (versión de la imagen fijada) con `--exit-code 1 --severity CRITICAL,HIGH --ignore-unfixed` en el job `imagen`; imagen base `python:3.12-slim`; el job `reescaneo` de `monitoreo.yml` vuelve a escanear cada 6 h la imagen `:produccion` con las CVE del día. | 5, 7 |
| T-12 | T — Manipulación | Una GitHub Action de terceros es comprometida (se mueve su etiqueta `v1`) y roba el `GITHUB_TOKEN` o altera la imagen. | GHA, F12 | A-07, A-12 | Todas las Actions fijadas por SHA completo de commit; `permissions: contents: read` para todo el workflow y `packages: write` solo en el job `publicar`; SBOM en formato SPDX con `anchore/sbom-action` de la imagen publicada. | 5 |
| T-13 | R — Repudio | El administrador niega haber cerrado un reporte o cambiado su estado ("yo no fui") y no hay forma de probarlo. | P3, D1, D2 | A-03, A-11 | Tabla `historial_estado` (reporte_id, usuario_id, estado_anterior, estado_nuevo, fecha UTC del servidor) en la que la app solo inserta, nunca actualiza ni borra; evento `cambio_estado` en el log con `usuario_id`, `reporte_id`, IP y fecha. | 3, 7 |
| T-14 | R — Repudio | Un residente niega haber escrito un comentario ofensivo o haber creado un reporte falso. | P2, D1 | A-03, A-11 | Reportes y comentarios guardan `usuario_id` tomado de la sesión y `creado_en` del servidor (no del cliente); no se pueden editar ni borrar desde la app; evento `reporte_creado` / `comentario_creado` en el log. | 3 |
| T-15 | R — Repudio | Un administrador niega haber creado o desactivado una cuenta, o no hay rastro de un ataque de fuerza bruta porque no se registran los inicios de sesión. | P1, P3, F9, D2 | A-11, A-06 | Logger `seguridad` del módulo `logging` a salida estándar (Render lo guarda en *Logs*) con los eventos `login_exitoso`, `login_fallido`, `cuenta_bloqueada`, `logout`, `usuario_creado`, `usuario_desactivado`, `acceso_denegado` (403), `recurso_no_encontrado_ajeno` (404 por intento de IDOR), `limite_excedido` (429), `csrf_invalido` y `error_interno` (500) (actor, objetivo, IP, fecha UTC); los datos que vienen del usuario se registran con `%r` para evitar inyección en los logs; **sin** contraseñas, hashes, cookies, tokens ni datos personales (solo IDs). | 3, 7 |
| T-16 | I — Divulgación | IDOR: un residente cambia el id en `/reportes/<id>` (o en `/reportes/<id>/comentarios`) y ve el reporte de otro residente. | P2, F4, F7, TB4 | A-03, A-02 | Para residentes, toda consulta filtra por dueño en la misma consulta: `obtener_reporte_propio(id)` hace `db.first_or_404(db.select(Reporte).filter_by(id=id, usuario_id=current_user.id))` → 404 (no 403, para no confirmar que existe); igual al comentar. Prueba automatizada con dos residentes ficticios. | 3 |
| T-17 | I — Divulgación | Los mensajes de error revelan si un usuario existe ("correo no registrado" frente a "contraseña incorrecta") o muestran el stack trace con rutas, versiones y consultas SQL. | P1, P2, P3, F1 | A-02, A-13 | Mensaje único "Correo o contraseña incorrectos." para todos los casos (incluida cuenta desactivada); verificar contra un hash ficticio cuando el usuario no existe para igualar tiempos; `DEBUG` apagado en producción; manejadores `@app.errorhandler(404)` y `(500)` con plantilla genérica; servidor de producción gunicorn (no el servidor de desarrollo de Flask). | 3, 6 |
| T-18 | I — Divulgación | Un secreto se filtra en el repositorio público (`SECRET_KEY`, `DATABASE_URL`, token de GitHub, Deploy Hook de Render) por un `.env` o un valor escrito en el código, o queda dentro de la imagen pública de GHCR. | GH, F10, F14 | A-04, A-05, A-07, A-08, A-09 | `.env` en `.gitignore` y en `.dockerignore` (junto con `.git` y `.github`), porque la imagen de GHCR es pública; la configuración se lee solo de `os.environ`; Gitleaks (`gitleaks-action`) sobre todo el historial en el job `secretos`, que bloquea el merge; *secret scanning* y *push protection* de GitHub activados; procedimiento: si se filtra, revocar y rotar de inmediato. | 3, 5 |
| T-19 | I — Divulgación | `/health` o los logs exponen información interna: versión, variables de entorno, cadena de conexión o datos personales de residentes. | P4, F9, F15, D2 | A-11, A-02, A-05 | `/health` responde solo `{"status": "ok"}` sin versión ni configuración; los logs registran IDs, nunca correos, teléfonos, contraseñas, hashes ni cookies; revisión de un ejemplo de log en el check 7. | 7 |
| T-20 | I — Divulgación | Interceptación o acceso indebido entre la app y la base de datos; o la app usa un usuario de BD con permisos excesivos que amplía el daño de una inyección. | F6, F7, F8, TB2 | A-02, A-05 | La app se conecta con la **Internal Database URL** de Render (misma región, red privada), así que el tráfico no sale a Internet; en *Access Control* de la base se bloquea todo acceso externo (sin reglas de IP permitidas); la URL externa, que exigiría TLS, no la usa la app; `DATABASE_URL` solo como variable de entorno de Render. | 6 |
| T-21 | D — Denegación de servicio | Flood de reportes: un residente (o un script con su sesión) crea miles de reportes o comentarios y satura la base de datos y la vista del admin. | P2, F4, D1 | A-03, A-14 | Flask-Limiter: `"10 per hour"` por usuario en POST `/reportes/nuevo` y `"30 per hour"` en POST de comentarios; longitudes máximas por campo; `MAX_CONTENT_LENGTH = 16 * 1024`; paginación de 20 reportes por página. | 3 |
| T-22 | D — Denegación de servicio | Flood de peticiones HTTP contra la app (incluido `/login`) que agota el único contenedor del plan gratuito. | TB1, P1, P2 | A-14 | Límite global por IP con Flask-Limiter (`"200 per hour"`); gunicorn con `--timeout 30` y número fijo de *workers*; Health Check Path `/health` en Render; job `disponibilidad` de `monitoreo.yml` cada 6 h, con correo de GitHub si falla; el riesgo restante se acepta (sección 6). | 3, 6, 7 |
| T-23 | D — Denegación de servicio | Abuso del bloqueo de cuentas: el atacante falla a propósito el login del administrador para dejarlo bloqueado y sin acceso. | P1, F2 | A-06, A-14 | Bloqueo **temporal** (15 min), nunca permanente; límite por IP además del contador por cuenta; al menos dos cuentas de administrador; evento `cuenta_bloqueada` en los logs de Render. | 3, 7 |
| T-24 | E — Elevación de privilegios | Un residente accede a rutas `/admin/*` escribiendo la URL directamente (lista de usuarios, crear usuario, cambiar estado). | P3, TB4 | A-06, A-02 | Blueprint `admin` con `before_request` que exige sesión iniciada y `current_user.rol == "admin"` → 403 y evento `acceso_denegado` en el log; el rol se lee de la base de datos en cada petición, nunca de la cookie ni de un campo del formulario; menús de admin ocultos no cuentan como control. | 3 |
| T-25 | E — Elevación de privilegios | Asignación masiva: un residente añade `rol=admin` a un formulario, o una cuenta desactivada sigue usando su sesión abierta. | P1, P2, P3 | A-06 | Ningún formulario de residente declara el campo `rol`; solo la ruta de admin para crear usuarios acepta `rol`, validado contra `{"residente", "admin"}`; el `user_loader` de Flask-Login devuelve `None` si `usuario.activo` es `False`, lo que cierra la sesión en la siguiente petición. | 3 |
| T-26 | E — Elevación de privilegios | El contenedor se ejecuta como `root`: una vulnerabilidad de ejecución de código en la app da control total del contenedor. | A-12, APP | A-12, A-08 | `Dockerfile` con usuario de sistema sin privilegios (`useradd --system --uid 10001 app` y `USER app`); imagen `slim` sin herramientas innecesarias; Trivy en el pipeline revisa la configuración y las vulnerabilidades de la imagen. | 5 |
| T-27 | S — Suplantación | Fallo abierto: el contador de bloqueo del login está dentro de un `try/except` que ignora errores; cuando la base de datos tarda en despertar (plan gratuito), la excepción se traga y el login sigue sin contar fallos; o Flask-Limiter se configura para ignorar los errores de su almacenamiento y deja de limitar. Origen: check 2 (OWASP A10, CWE-636). | P1, F2, F6 | A-06 | Ante cualquier excepción en un control de seguridad, se niega la petición (fallo cerrado) y se registra el error; prohibido `except: pass` en autenticación y autorización; prueba que simula un error de base de datos en `/login` y espera un rechazo. | 3 |
| T-28 | S — Suplantación | El límite `"5 per minute"` de Flask-Limiter usa almacenamiento en memoria (`memory://`) y gunicorn arranca varios *workers*: cada uno lleva su propio contador y el límite real es 5 × número de *workers*, lo que debilita la defensa contra la fuerza bruta (T-01). Origen: check 2. | P1, F1, F2 | A-06, A-01 | gunicorn con **1 worker** (`--workers 1`) en el plan gratuito de Render, para que haya un único contador; el bloqueo por cuenta usa el contador en la base de datos, que no depende del almacenamiento del limitador; la simulación del check 7 comprueba que el 429 llega al sexto intento. Mejora futura si se escala a varios *workers*: almacenamiento compartido en Redis para Flask-Limiter. | 3, 7 |
| T-29 | E — Elevación de privilegios | Depurador interactivo de Werkzeug expuesto en producción por `FLASK_DEBUG=1` o por usar `flask run`: un atacante provoca un error y obtiene una consola Python en el servidor (ejecución remota de código). T-17 cubre la divulgación del *traceback*, pero no la ejecución de código. Origen: check 2 (OWASP A02, CWE-489). | P1, P2, P3, TB1 | A-14, A-08, A-05 | Imagen con `CMD` de gunicorn, nunca `flask run`; `FLASK_DEBUG` no definido en Render; la app se niega a arrancar si `app.debug` es `True` en producción; comprobación en el check 6 de que un error devuelve la página 500 genérica. | 3, 6 |

### 4.1 Conteo por categoría

| Categoría | IDs | Total |
|---|---|:---:|
| S — Suplantación | T-01, T-02, T-03, T-04, T-27, T-28 | 6 |
| T — Manipulación | T-05, T-06, T-07, T-08, T-09, T-10, T-11, T-12 | 8 |
| R — Repudio | T-13, T-14, T-15 | 3 |
| I — Divulgación de información | T-16, T-17, T-18, T-19, T-20 | 5 |
| D — Denegación de servicio | T-21, T-22, T-23 | 3 |
| E — Elevación de privilegios | T-24, T-25, T-26, T-29 | 4 |
| **Total** | | **29** |

### 4.2 Escenarios obligatorios cubiertos

| Escenario pedido | Amenaza |
|---|---|
| Fuerza bruta / *credential stuffing* contra el login del admin | T-01 |
| Robo o fijación de sesión (cookie sin HttpOnly/Secure/SameSite) | T-02, T-03 |
| IDOR en `/reportes/<id>` | T-16 |
| Residente cambia el estado enviando la petición a mano | T-05 |
| Residente crea un reporte a nombre de otro | T-06 |
| Inyección SQL en filtros o búsqueda | T-07 |
| XSS en descripción o comentarios | T-08 |
| CSRF en cambiar estado o crear usuario | T-09 |
| Repudio por falta de logs | T-13, T-14, T-15 |
| Errores que revelan si un usuario existe o el stack trace | T-17 |
| Flood de reportes o de peticiones (DoS) | T-21, T-22 |
| Secreto filtrado en el repositorio | T-18 |
| Dependencia maliciosa o inventada, o imagen vulnerable | T-11 |
| Residente accede a rutas `/admin` | T-24 |
| Cambio no autorizado que llega a producción saltándose el pipeline | T-10 |

---

## 5. Lista de tareas para el check 3

Generada a partir de las mitigaciones de la matriz con check 3. Cada tarea indica las amenazas que cierra.

### Dependencias

- [ ] Verificar en pypi.org cada paquete (autor, repositorio, actividad) **antes de instalarlo** y fijar versiones en `requirements.txt`; los agentes de IA pueden sugerir paquetes inexistentes (*slopsquatting*). (T-11; H-09 del check 2)

### Autenticación

- [ ] Hashear contraseñas con Argon2id usando `argon2-cffi` (`PasswordHasher`); nunca texto plano, MD5 ni SHA-1. (T-01)
- [ ] Exigir contraseñas de al menos 12 caracteres al crear usuarios. (T-01)
- [ ] Mensaje único "Correo o contraseña incorrectos." para usuario inexistente, contraseña errónea o cuenta desactivada. (T-17)
- [ ] Verificar contra un hash ficticio cuando el usuario no existe, para igualar los tiempos de respuesta. (T-17)
- [ ] Bloqueo temporal de 15 min tras 10 fallos consecutivos, nunca permanente. (T-01, T-23)
- [ ] Crear al menos dos cuentas de administrador ficticias en los datos semilla. (T-23)

### Sesiones

- [ ] Configurar `SESSION_COOKIE_HTTPONLY=True`, `SESSION_COOKIE_SECURE=True`, `SESSION_COOKIE_SAMESITE="Lax"` y `PERMANENT_SESSION_LIFETIME` de 30 min. (T-02)
- [ ] Llamar `session.clear()` antes de `login_user()` y usar `session_protection = "strong"` de Flask-Login. (T-03)
- [ ] Logout real por POST: `logout_user()` + `session.clear()`. (T-03)
- [ ] Leer `SECRET_KEY` solo de `os.environ` y abortar el arranque si falta. (T-04)
- [ ] `user_loader` que devuelve `None` si el usuario está desactivado. (T-25)

### Control de acceso

- [ ] Decorador `@rol_requerido("admin")` y `before_request` del blueprint `admin` → 403 para residentes. (T-05, T-24)
- [ ] Leer el rol de la base de datos en cada petición, nunca de la cookie ni del formulario. (T-24, T-25)
- [ ] Filtrar por dueño todas las consultas de residente: `filter_by(id=id, usuario_id=current_user.id).first_or_404()`. (T-16)
- [ ] Asignar `reporte.usuario_id` y `comentario.usuario_id` desde `current_user.id`, nunca desde el formulario. (T-06, T-14)
- [ ] Validar el cambio de estado contra la lista blanca y las transiciones permitidas. (T-05)
- [ ] Ningún formulario de residente declara `rol`; el de admin lo valida contra lista blanca. (T-25)
- [ ] Pruebas automatizadas: residente A no ve el reporte de B (404), residente no accede a `/admin/*` (403). (T-16, T-24)

### Validación de entradas

- [ ] Usar solo el ORM de SQLAlchemy con parámetros; prohibido `text()` o `execute()` con cadenas concatenadas. (T-07)
- [ ] Validar `estado` y `categoria` contra listas blancas y limitar `q` a 100 caracteres. (T-07)
- [ ] Mantener el autoescape de Jinja2 y no usar `|safe` ni `Markup()` sobre datos de usuario. (T-08)
- [ ] Longitudes máximas: título 120, descripción 2000, comentario 1000 caracteres; `MAX_CONTENT_LENGTH = 16 KB`. (T-08, T-21)
- [ ] Cabecera `Content-Security-Policy` restrictiva y HSTS. (T-02, T-08)

### CSRF y límite de intentos

- [ ] Activar `CSRFProtect` de Flask-WTF globalmente; ninguna acción que cambie estado por GET. (T-09)
- [ ] Flask-Limiter: `"5 per minute"` por IP en POST `/login`. (T-01, T-23)
- [ ] gunicorn con 1 worker (`--workers 1`) en el plan gratuito de Render, para que el contador en memoria de Flask-Limiter sea único. (T-28)
- [ ] Flask-Limiter: `"10 per hour"` por usuario en crear reportes y `"30 per hour"` en comentarios. (T-21)
- [ ] Límite global por IP (`"200 per hour"`) y paginación de 20 reportes por página. (T-21, T-22)

### Errores y secretos

- [ ] `DEBUG` apagado en producción y gunicorn como servidor. (T-17)
- [ ] Manejadores de error 404 y 500 con plantilla genérica, sin stack trace. (T-17)
- [ ] Fallo cerrado en los controles de seguridad: ante cualquier excepción en autenticación, bloqueo de cuentas o autorización se niega la petición y se registra el error; prohibido `except: pass`; prueba que simula un error de base de datos en `/login` y espera un rechazo. (T-27)
- [ ] Imagen con `CMD` de gunicorn (nunca `flask run`), sin `FLASK_DEBUG`, y la app se niega a arrancar si `app.debug` es `True` en producción, para que el depurador de Werkzeug nunca quede expuesto. (T-29)
- [ ] Toda la configuración sensible (`SECRET_KEY`, `DATABASE_URL`) solo desde variables de entorno; `.env` en `.gitignore`. (T-04, T-18)

### Logs

- [ ] Logger `seguridad` (módulo `logging`) a salida estándar, con datos del usuario registrados con `%r`, para los eventos `login_exitoso`, `login_fallido`, `cuenta_bloqueada`, `logout`, `usuario_creado`, `usuario_desactivado`, `acceso_denegado`, `reporte_creado`, `comentario_creado`, `cambio_estado`. (T-13, T-14, T-15)
- [ ] Los logs incluyen actor, objetivo, IP y fecha UTC, y nunca contraseñas, hashes, cookies, tokens ni datos personales. (T-15)
- [ ] Tabla `historial_estado` en la que la app solo inserta. (T-13)
- [ ] Reportes y comentarios sin edición ni borrado, con `creado_en` del servidor. (T-14)

---

## 6. Riesgos aceptados o residuales

| ID | Riesgo | Por qué no se mitiga del todo | Cómo se reduce |
|---|---|---|---|
| R-01 | **Disponibilidad limitada por el plan gratuito de Render.** Un flood de peticiones deja la app sin servicio y no hay WAF ni protección DDoS que el equipo pueda configurar. El plan gratuito apaga el servicio tras 15 minutos sin visitas y la siguiente visita tarda unos 50 segundos en responder (guía, paso 7). El monitoreo corre cada 6 horas, así que una caída puede pasar inadvertida hasta 6 horas. La base PostgreSQL gratuita tiene 1 GB, solo se permite una por *workspace*, **expira a los 30 días de creada** y sus datos se borran 14 días después si no se pasa a un plan de pago. |  Es un proyecto académico sin presupuesto; un plan de pago, un WAF externo o un monitoreo más frecuente están fuera de alcance. | Límites de Flask-Limiter (T-21, T-22), Health Check Path en Render, `monitoreo.yml` con correo de GitHub si falla (check 7) y aceptación explícita del arranque lento. Se acepta la expiración de la base: se registra su fecha de creación (en `docs/06-nube.md`) para garantizar que siga activa hasta recibir la nota; los datos son ficticios y se pueden volver a sembrar. |
| R-02 | **Sin autenticación multifactor (MFA) para el administrador.** Si la contraseña del admin se filtra por *phishing* o reutilización, el límite de intentos no lo impide. | Implementar MFA (TOTP) añade complejidad y dependencias que no caben en el tiempo del proyecto. | Contraseña larga con Argon2id, bloqueo temporal y eventos `login_fallido` / `login_exitoso` en los logs para detectar accesos anómalos (T-01, T-15). La app no genera alertas propias por correo: esos eventos se revisan en los logs de Render. |
| R-03 | **Logs sin almacenamiento inmutable ni retención larga.** Los logs viven en la consola de Render, que en el plan Hobby los retiene solo **7 días**, y quien controle la cuenta de Render podría perderlos. | Enviar logs a un SIEM externo o almacenamiento WORM está fuera de alcance. | El historial de estados en la BD (T-13) conserva lo esencial; la evidencia del incidente del check 7 se captura en `docs/evidencias/` **el mismo día** de la simulación. Opción futura: *log streams* de Render hacia un proveedor syslog. |

---

## Referencias

- Render — *Postgres databases* (URL interna y externa, control de acceso): <https://render.com/docs/databases>
- Render — *Deploy for free* (límites del plan gratuito, expiración de Postgres gratuito): <https://render.com/docs/free>
- Render — *Logging* (retención de logs y *log streams*): <https://render.com/docs/logging>
- República de Panamá — Ley 81 de 26 de marzo de 2019, sobre protección de datos personales.
- República de Panamá — Decreto Ejecutivo 285 de 28 de mayo de 2021, que reglamenta la Ley 81 de 2019.
- UTP, Aplicaciones Seguras — *Guía práctica: Del commit a producción (CI/CD seguro)*, pasos 1 a 8.
- Proyecto Integrador — Aplicaciones Seguras, UTP, Prof. Juan Antonio Zamora Arosemena.
