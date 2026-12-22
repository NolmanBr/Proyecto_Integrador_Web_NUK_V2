# Check 2 — Análisis de vulnerabilidades: PH Reportes

> Proyecto integrador · Aplicaciones Seguras · UTP
> Fase de diseño: la aplicación aún no existe. Los hallazgos son riesgos concretos del diseño del check 1 ([`01-modelo-de-amenazas.md`](01-modelo-de-amenazas.md)), descritos como ataques contra sus rutas, roles y datos. Todos los datos mencionados son ficticios.

---

## 0. Resumen

Se revisó el diseño de PH Reportes (app Flask, PostgreSQL en Render, pipeline de GitHub Actions e imagen en GHCR) contra las 10 categorías del **OWASP Top 10:2025** y se documentaron **10 hallazgos** con su CWE (catálogo MITRE) y su puntuación **CVSS v3.1** (vector completo y puntaje base calculado con la fórmula oficial).
Los 3 hallazgos más prioritarios son: **H-06** `SECRET_KEY` escrita en el código o publicada (9.4, crítica, sin autenticación), **H-09** dependencia inventada o vulnerable en la cadena de suministro (8.3) y **H-02** residente que accede a las rutas `/admin/*` (8.3).
El orden de corrección de la sección 4 es el orden de trabajo del check 3.

---

## 1. Metodología

- **Referencia:** OWASP Top 10:2025 (versión vigente), <https://owasp.org/Top10/2025/>. La asignación de cada CWE a una categoría se tomó de la lista *List of Mapped CWEs* de cada categoría.
- **CWE:** catálogo MITRE (<https://cwe.mitre.org>). Solo IDs reales, con su nombre oficial en inglés. Se prefirieron entradas con uso de mapeo *ALLOWED* y se evitaron las *DISCOURAGED* (por ejemplo, CWE-285 frente a CWE-862).
- **CVSS v3.1:** vector completo `CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_` y puntaje base. Cada puntaje se calculó con la fórmula de la especificación de FIRST:
  - `ISS = 1 − (1 − C) × (1 − I) × (1 − A)`
  - Alcance sin cambio (S:U): `Impact = 6.42 × ISS`; `Base = Roundup(min(Impact + Exploitability, 10))`
  - Alcance con cambio (S:C): `Impact = 7.52 × (ISS − 0.029) − 3.25 × (ISS − 0.02)^15`; `Base = Roundup(min(1.08 × (Impact + Exploitability), 10))`
  - `Exploitability = 8.22 × AV × AC × PR × UI`
  - Pesos: AV N 0.85 · AC L 0.77, H 0.44 · PR N 0.85, L 0.62 (0.68 con S:C) · UI N 0.85, R 0.62 · C/I/A H 0.56, L 0.22, N 0
  - Severidad: 0.1–3.9 Baja · 4.0–6.9 Media · 7.0–8.9 Alta · 9.0–10.0 Crítica.
  - Los puntajes se comprobaron además con un vector de control (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` → 9.8, valor de referencia conocido).
- **Supuesto de puntuación:** cada hallazgo se puntúa como si el control del check 1 **no** estuviera implementado (riesgo del diseño antes del check 3).
- **Criterio de disponibilidad uniforme:** un hallazgo que termina en tomar la cuenta de administrador lleva **A:L**, porque el administrador puede desactivar residentes, pero los reportes no se borran (solo se cierran).
- **Alcance:** app Flask, base de datos PostgreSQL en Render, pipeline de GitHub Actions e imagen en GHCR. **Fuera de alcance:** la infraestructura propia de Render y de GitHub.
- **Fuente de los escenarios:** matriz STRIDE del check 1 (IDs T-01 a T-26) y activos A-01 a A-14. Este análisis añadió a esa matriz las amenazas T-27, T-28 y T-29 (sección 5).

---

## 2. Revisión contra el OWASP Top 10:2025

### A01 Broken Access Control

- **¿Aplica?** **Sí.** Hay dos roles con permisos distintos (residente y administrador) y reportes que pertenecen a un residente. Es la categoría con más superficie en PH Reportes.
- **Cómo podría explotarse:**
  - IDOR: la residente ficticia `residente1@example.com` abre `/reportes/14` (suyo) y cambia la URL a `/reportes/15`, `/reportes/16`… hasta ver reportes ajenos con nombre y apartamento del autor; también comenta en `/reportes/15/comentarios`.
  - Falta de autorización por rol: con su sesión de residente envía `POST /admin/reportes/15/estado` con `estado=cerrado`, o abre `/admin/usuarios` y crea una cuenta con `rol=admin`.
  - CSRF (CWE-352 está mapeado en A01 en 2025): el administrador, con la sesión abierta, visita una página maliciosa que envía un formulario oculto a `POST /admin/usuarios`.
  - **SSRF (CWE-918, dentro de A01 en 2025): no aplica.** La app no hace peticiones salientes con una URL que venga del usuario: no hay subida de archivos por URL, ni *webhooks*, ni vistas previas de enlaces (fuera de alcance en el check 1, sección 1.4). Las únicas peticiones salientes son del pipeline (Deploy Hook) y usan una URL fija guardada como secreto. Si en el futuro se añade una función así, la categoría pasa a aplicar.
- **Control que lo previene:** consultas de residente siempre filtradas por dueño (`filter_by(id=id, usuario_id=current_user.id).first_or_404()` → 404); blueprint `admin` con `before_request` y decorador `@rol_requerido("admin")` → 403; rol leído de la base de datos en cada petición; `CSRFProtect` global de Flask-WTF y `SameSite=Lax`; pruebas automatizadas con dos residentes y un admin ficticios. Se implementa en el **check 3**.
- **Amenazas STRIDE:** T-05, T-06, T-09, T-16, T-24, T-25. **Hallazgos:** H-01, H-02, H-04.

### A02 Security Misconfiguration

- **¿Aplica?** **Sí.** Flask trae valores por defecto inseguros para producción (servidor de desarrollo, `DEBUG`, cookies sin `Secure`) y la app depende de cabeceras de seguridad que hay que añadir a mano.
- **Cómo podría explotarse:**
  - La imagen arranca con `FLASK_DEBUG=1`: un error 500 en `/reportes?estado=xyz` muestra el *traceback* con rutas, versiones y la consulta SQL; con el depurador interactivo de Werkzeug expuesto, un atacante puede llegar a ejecutar código (CWE-489 *Active Debug Code*, mapeado en A02).
  - Falta la cabecera `Content-Security-Policy` o `X-Frame-Options`, lo que agrava un XSS (H-05) o permite *clickjacking* sobre `/admin/reportes/<id>/estado`.
  - Cookie de sesión sin `Secure`/`HttpOnly`/`SameSite` (T-02).
- **Control que lo previene:** `DEBUG` apagado y gunicorn como servidor (check 3 y verificación en Render, check 6); manejadores 404/500 genéricos (check 3); cabeceras en `@app.after_request` y job `cabeceras` de `monitoreo.yml` que falla si desaparecen (checks 3 y 7); banderas de la cookie configuradas y verificadas en `Set-Cookie` (check 3).
- **Amenazas STRIDE:** T-02, T-08, T-17, T-19, T-26. **Hallazgos:** H-08 (y H-05 como agravante). Amenaza nueva T-29 (sección 5).

### A03 Software Supply Chain Failures

- **¿Aplica?** **Sí.** La app depende de paquetes de PyPI (Flask, Flask-Login, Flask-WTF, Flask-Limiter, SQLAlchemy, argon2-cffi, gunicorn), de la imagen base `python:3.12-slim` y de GitHub Actions de terceros; además, el equipo usa agentes de IA que pueden inventar nombres de paquetes.
- **Cómo podría explotarse:** al pedirle a un agente «añade límite de intentos a Flask», sugiere un paquete con un nombre parecido pero inexistente; un atacante ya lo registró en PyPI con un `setup.py` que, al instalarse en el job `dependencias` o al construir la imagen, lee las variables de entorno y envía la `SECRET_KEY` y el `GITHUB_TOKEN` a un servidor externo. Variante: una versión de Flask o de la imagen base con CVE conocidos llega a producción.
- **Control que lo previene:** verificar cada paquete en pypi.org (autor, repositorio, actividad) antes de añadirlo y fijar versiones en `requirements.txt` (check 3, al crear el proyecto); `pip-audit` y Trivy bloqueantes, Dependabot, Actions fijadas por SHA y SBOM (check 5); reescaneo de la imagen `:produccion` cada 6 h (check 7).
- **Amenazas STRIDE:** T-11, T-12. **Hallazgos:** H-09.

### A04 Cryptographic Failures

- **¿Aplica?** **Parcial.** El cifrado en tránsito hacia el usuario (TLS) lo pone Render, fuera de alcance; la conexión app ↔ base de datos usa la red privada de Render (T-20). Pero el equipo sí decide dos cosas criptográficas: el hash de contraseñas y la `SECRET_KEY` que firma la cookie de sesión.
- **Cómo podría explotarse:**
  - La `SECRET_KEY` queda escrita en `config.py` (por ejemplo, el valor de ejemplo que sugiere un tutorial o un agente de IA) en el repositorio público: cualquiera firma una cookie con `_user_id` del administrador y entra como él (CWE-321 *Use of Hard-coded Cryptographic Key*, mapeado en A04).
  - Contraseñas guardadas con SHA-256 sin sal: si se filtra la tabla `usuarios`, se rompen por diccionario en minutos.
- **Control que lo previene:** `SECRET_KEY` aleatoria de 32 bytes leída solo de `os.environ`, la app no arranca sin ella (check 3) y distinta por entorno en Render (check 6); Argon2id con `argon2-cffi` (check 3); Gitleaks bloqueante (check 5).
- **Amenazas STRIDE:** T-01, T-04, T-18, T-20. **Hallazgos:** H-06.

### A05 Injection

- **¿Aplica?** **Sí.** La app recibe texto libre (título, descripción, comentarios, búsqueda `q`) y filtros (`estado`, `categoria`) que terminan en consultas SQL, en plantillas HTML y en los logs.
- **Cómo podría explotarse:**
  - XSS almacenado: un residente escribe `<script>…</script>` en la descripción de un reporte; cuando el administrador abre `/admin/reportes/15`, el script se ejecuta con su sesión y crea un usuario administrador (H-05).
  - Inyección SQL: `GET /reportes?q=' OR 1=1--` si alguien arma la consulta con un *f-string* en `text()`; con el ORM y parámetros ligados el riesgo es bajo, por eso no se registra como hallazgo aparte (queda cubierto por T-07).
  - Inyección en logs (CWE-117): un correo con saltos de línea en `/login` crea líneas falsas en el log; se evita registrando con `%r` (T-15).
- **Control que lo previene:** autoescape de Jinja2 activo y prohibido `|safe`/`Markup()` sobre datos de usuario; CSP `default-src 'self'`; solo ORM con parámetros; listas blancas para `estado` y `categoria`; longitudes máximas. Se implementa en el **check 3** (CSP vigilada en el check 7).
- **Amenazas STRIDE:** T-07, T-08, T-15. **Hallazgos:** H-05.

### A06 Insecure Design

- **¿Aplica?** **Sí.** Es transversal: un fallo de lógica de negocio no se corrige con una librería. Las reglas de PH Reportes (los reportes no se borran, solo el admin cambia estados, no se reabre un reporte cerrado, el admin no puede desactivarse a sí mismo, no hay autorregistro) deben estar en el servidor.
- **Cómo podría explotarse:** un residente envía `POST /reportes/nuevo` con un campo extra `usuario_id=2` y crea un reporte falso a nombre de su vecino (asignación masiva); o un admin cambia un reporte `cerrado` a `abierto` y se pierde la trazabilidad; o se piden 1000 reportes por minuto porque no hay límite por usuario (T-21).
- **Control que lo previene:** tabla de permisos del check 1 (sección 1.2) implementada en el servidor; `reporte.usuario_id` y `comentario.usuario_id` tomados de `current_user.id`; formularios Flask-WTF que no declaran `usuario_id` ni `rol`; transiciones de estado en lista blanca; límites por usuario; pruebas de abuso (misuse cases) con cuentas ficticias. **Check 3.** El propio modelo de amenazas (check 1) y este análisis son el control de diseño.
- **Amenazas STRIDE:** T-05, T-06, T-21, T-23, T-25. **Hallazgos:** H-01, H-02 (ambos son, en el fondo, reglas de diseño que faltan en el servidor).

### A07 Authentication Failures

- **¿Aplica?** **Sí.** El acceso es por correo y contraseña, sin MFA (riesgo aceptado R-02 del check 1), y la cuenta de administrador es el objetivo principal (A-06).
- **Cómo podría explotarse:**
  - Fuerza bruta o *credential stuffing*: un script prueba miles de pares correo/contraseña filtrados de otros sitios contra `POST /login` del admin (H-03).
  - Enumeración de usuarios: `POST /login` responde «correo no registrado» para un correo y «contraseña incorrecta» para otro, o tarda más cuando el usuario existe; el atacante arma la lista de correos válidos de residentes y del admin (H-07).
  - Fijación de sesión o sesión que sigue válida tras el logout (T-03).
- **Control que lo previene:** Argon2id y mínimo 12 caracteres; Flask-Limiter `"5 per minute"` por IP en `POST /login`; bloqueo temporal de 15 min tras 10 fallos (contador en la base de datos); mensaje único «Correo o contraseña incorrectos.» y verificación contra un hash ficticio; `session.clear()` antes de `login_user()` y logout por POST. **Check 3**, con la simulación de fuerza bruta del **check 7**.
- **Amenazas STRIDE:** T-01, T-02, T-03, T-17, T-23. **Hallazgos:** H-03, H-07.

### A08 Software or Data Integrity Failures

- **¿Aplica?** **Parcial.** La app no deserializa objetos de fuentes no confiables (la cookie de Flask es JSON firmado con `itsdangerous`, no `pickle`) y no tiene actualizaciones automáticas propias. Sí aplica a la integridad del artefacto desplegado y de la cookie firmada.
- **Cómo podría explotarse:** alguien con el Deploy Hook de Render (`RENDER_DEPLOY_HOOK`) despliega `ghcr.io/<repo>:latest` con una imagen que no pasó por la aprobación; o una Action de terceros fijada por etiqueta `v1` es movida a un commit malicioso que altera la imagen antes de publicarla; o, con la `SECRET_KEY` filtrada (H-06), se fabrica una cookie de sesión válida. CWE-829 *Inclusion of Functionality from Untrusted Control Sphere* (mapeado en A08) describe el caso de la Action de terceros.
- **Control que lo previene:** entorno `production` con aprobación, Deploy Hook solo como secreto de ese entorno, despliegue de la imagen del SHA aprobado y nunca `latest`, Actions fijadas por SHA, SBOM (**check 5** y **check 6**); `SECRET_KEY` fuera del código (check 3).
- **Amenazas STRIDE:** T-04, T-10, T-12. **Hallazgos:** H-06, H-09 (relacionados por la integridad de la cookie y de la imagen).

### A09 Security Logging and Alerting Failures

- **¿Aplica?** **Sí.** El check 7 exige detectar un ataque de fuerza bruta en los logs; si los eventos no se registran, no hay detección ni evidencia contra el repudio.
- **Cómo podría explotarse:** un atacante prueba 2 000 contraseñas contra el admin durante la noche; la app no registra `login_fallido` ni `cuenta_bloqueada`, así que nadie se entera. Al día siguiente, un administrador niega haber cerrado el reporte 15 y no hay `cambio_estado` con su `usuario_id`. Variante opuesta: el log registra la contraseña escrita en el formulario o el correo del residente (A-11, C).
- **Control que lo previene:** logger `seguridad` con los eventos del check 1 (`login_exitoso`, `login_fallido`, `cuenta_bloqueada`, `logout`, `usuario_creado`, `usuario_desactivado`, `acceso_denegado`, `reporte_creado`, `comentario_creado`, `cambio_estado`), solo con IDs, IP y fecha UTC (**check 3**); tabla `historial_estado` solo de inserción (check 3); revisión de logs y simulación de incidente, correo de GitHub ante fallos del monitoreo (**check 7**). Límite aceptado: retención de 7 días en Render (R-03).
- **Amenazas STRIDE:** T-13, T-14, T-15, T-19. **Hallazgos:** H-10.

### A10 Mishandling of Exceptional Conditions

- **¿Aplica?** **Sí.** Toda ruta puede fallar (base de datos dormida en el plan gratuito, entrada inesperada, error del limitador), y la forma en que la app falla decide si se filtra información o si un control se salta.
- **Cómo podría explotarse:**
  - `GET /reportes?page=abc` lanza una excepción no manejada; con `DEBUG` encendido, la respuesta 500 muestra el *traceback* con la consulta SQL, los nombres de tablas y la ruta del código (CWE-209, mapeado en A10, H-08).
  - Falla abierta (CWE-636 *Not Failing Securely ('Failing Open')*): el código del bloqueo de cuentas está dentro de un `try/except: pass`; cuando la base tarda en despertar, la excepción se traga y el login sigue sin contar los fallos. O Flask-Limiter se configura para ignorar los errores de su almacenamiento y deja de limitar. Amenaza nueva T-27 (sección 5).
- **Control que lo previene:** manejadores `@app.errorhandler(404)` y `(500)` con plantilla genérica y registro del error en el log (sin datos sensibles); `DEBUG` apagado; validar tipos de parámetros (`request.args.get("pagina", 1, type=int)`); en controles de seguridad, ante una excepción se **niega** el acceso (fallo cerrado), nunca se continúa. **Check 3**; verificación de `DEBUG` en Render (**check 6**).
- **Amenazas STRIDE:** T-17, T-19. **Hallazgos:** H-08.

### Tabla resumen

| Categoría | Aplica | Hallazgos | Control principal | Check |
|---|---|---|---|---|
| A01 Broken Access Control | Sí | H-01, H-02, H-04 | Filtro por dueño, `before_request` de rol en `/admin/*`, `CSRFProtect` | 3 |
| A02 Security Misconfiguration | Sí | H-08 | `DEBUG` apagado, gunicorn, cabeceras de seguridad, banderas de cookie | 3, 6, 7 |
| A03 Software Supply Chain Failures | Sí | H-09 | Verificar paquetes en PyPI, versiones fijadas, `pip-audit`, Trivy, Dependabot | 3, 5, 7 |
| A04 Cryptographic Failures | Parcial | H-06 | `SECRET_KEY` aleatoria solo en variables de entorno, Argon2id, Gitleaks | 3, 5, 6 |
| A05 Injection | Sí | H-05 | Autoescape de Jinja2 sin `safe`, CSP, ORM con parámetros | 3, 7 |
| A06 Insecure Design | Sí | H-01, H-02 | Reglas de negocio y permisos en el servidor, pruebas de abuso | 3 |
| A07 Authentication Failures | Sí | H-03, H-07 | Flask-Limiter, bloqueo temporal, mensaje único, Argon2id | 3, 7 |
| A08 Software or Data Integrity Failures | Parcial | H-06, H-09 | Despliegue del SHA aprobado, Actions por SHA, entorno `production` | 5, 6 |
| A09 Security Logging and Alerting Failures | Sí | H-10 | Logger `seguridad` con eventos y sin datos sensibles, `historial_estado` | 3, 7 |
| A10 Mishandling of Exceptional Conditions | Sí | H-08 | Manejadores de error genéricos, fallo cerrado en controles | 3, 6 |

---

## 3. Hallazgos con CWE y CVSS

| ID | Hallazgo | OWASP 2025 | CWE (ID + nombre) | Vector CVSS 3.1 | Puntaje | Severidad | T-xx |
|---|---|---|---|---|---|---|---|
| H-01 | IDOR: un residente ve y comenta reportes ajenos cambiando el id en `/reportes/<id>` | A01 | CWE-639 Authorization Bypass Through User-Controlled Key | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N` | 7.1 | Alta | T-16 |
| H-02 | Un residente usa las rutas `/admin/*` (cambiar estado, crear usuarios) | A01 | CWE-862 Missing Authorization | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:L` | 8.3 | Alta | T-24, T-05, T-25 |
| H-03 | Fuerza bruta o *credential stuffing* contra `POST /login` del admin | A07 | CWE-307 Improper Restriction of Excessive Authentication Attempts | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:L` | 7.7 | Alta | T-01, T-23 |
| H-04 | CSRF en `POST /admin/usuarios` y `POST /admin/reportes/<id>/estado` | A01 | CWE-352 Cross-Site Request Forgery (CSRF) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:L` | 8.3 | Alta | T-09 |
| H-05 | XSS almacenado en la descripción o en un comentario, ejecutado en la sesión del admin | A05 | CWE-79 Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') | `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:L` | 8.9 | Alta | T-08 |
| H-06 | `SECRET_KEY` escrita en el código o en un `.env` del repo o de la imagen pública | A04 | CWE-321 Use of Hard-coded Cryptographic Key | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L` | 9.4 | Crítica | T-04, T-18 |
| H-07 | El login revela si un correo está registrado (mensaje o tiempo distinto) | A07 | CWE-204 Observable Response Discrepancy | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | Media | T-17 |
| H-08 | Error 500 con *traceback* (rutas, versiones, SQL) por `DEBUG` encendido o excepción no manejada | A10 | CWE-209 Generation of Error Message Containing Sensitive Information | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | Media | T-17, T-19 |
| H-09 | Dependencia inventada (*slopsquatting*) o vulnerable llega al pipeline y a la imagen | A03 | CWE-1357 Reliance on Insufficiently Trustworthy Component | `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:H` | 8.3 | Alta | T-11, T-12 |
| H-10 | No se registran los eventos de seguridad (login fallido, acceso denegado, cambio de estado) | A09 | CWE-778 Insufficient Logging | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` | 5.3 | Media | T-13, T-15 |

**CWE distintos a los sugeridos, y por qué:**

- **H-02 → CWE-862 y no CWE-285.** MITRE marca CWE-285 *Improper Authorization* como *DISCOURAGED* para mapear vulnerabilidades por ser demasiado general. El escenario es que la ruta `/admin/*` **no tiene** comprobación de rol, que es exactamente CWE-862 *Missing Authorization*.
- **H-06 → CWE-321 y no CWE-798 ni CWE-540.** La `SECRET_KEY` de Flask no es una credencial de inicio de sesión sino una **clave criptográfica** que firma la cookie; CWE-321 *Use of Hard-coded Cryptographic Key* es hija de CWE-798 *Use of Hard-coded Credentials* y describe el caso con más precisión. En el Top 10:2025, CWE-321 está en A04, CWE-798 en A07 y CWE-540 *Inclusion of Sensitive Information in Source Code* en A01. Si el secreto filtrado fuera la contraseña del admin semilla o la `DATABASE_URL`, el CWE adecuado sería CWE-798.
- **H-09 → CWE-1357 y no CWE-829.** Un paquete inventado y registrado por un atacante es un componente en el que se confía sin verificarlo: CWE-1357 *Reliance on Insufficiently Trustworthy Component* (A03 en 2025). CWE-829 está mapeado en A08 y describe mejor el caso de la Action de terceros (T-12). La variante «dependencia con CVE conocido» encaja en CWE-1395 *Dependency on Vulnerable Third-Party Component* (también A03).
- **H-07 → CWE-204.** CWE-204 *Observable Response Discrepancy* **no figura** en el mapeo oficial de CWE del OWASP Top 10:2025. Se asigna a **A07 por criterio del equipo**, porque la enumeración de usuarios facilita los ataques de autenticación (H-03: fuerza bruta y *credential stuffing* contra cuentas que se sabe que existen).

### Fichas de hallazgos

#### H-01 — IDOR en `/reportes/<id>` (CWE-639)

**Escenario de explotación**
1. La residente ficticia Ana Pérez (`residente1@example.com`, apto 12-B) inicia sesión y crea un reporte; la app la lleva a `/reportes/14`.
2. Cambia la URL a `/reportes/13`. La vista hace `Reporte.query.get_or_404(id)` sin filtrar por dueño y muestra el reporte de otro residente: «Puerta del apto 7-A no cierra, salgo de viaje el viernes», con su nombre y apartamento.
3. Con un script recorre `/reportes/1` a `/reportes/500` y descarga todos los reportes del edificio.
4. Envía `POST /reportes/13/comentarios` y deja un comentario en un reporte que no es suyo.

**Justificación de cada métrica**

| Métrica | Valor | Por qué |
|---|---|---|
| AV | N | Se explota por HTTPS desde Internet, contra la URL pública de Render. |
| AC | L | Solo hay que cambiar un número en la URL; los IDs son enteros secuenciales y predecibles. |
| PR | L | Hace falta una cuenta de residente (privilegio bajo); no hay autorregistro, pero cualquier residente la tiene. |
| UI | N | No requiere que otra persona haga nada. |
| S | U | El impacto queda dentro de la propia app (sus datos), que es el mismo componente vulnerable. |
| C | H | Por enumeración se leen **todos** los reportes con nombre y apartamento de cada residente (A-02, A-03). |
| I | L | Puede añadir comentarios en reportes ajenos, pero no cambiar estado ni borrar (el impacto de integridad es limitado). |
| A | N | Leer o comentar no afecta la disponibilidad. |

**Cálculo:** ISS = 1 − (1 − 0.56)(1 − 0.22)(1 − 0) = 0.6568 · Impact = 6.42 × 0.6568 = 4.2167 · Exploitability = 8.22 × 0.85 × 0.77 × 0.62 × 0.85 = 2.8353 · Base = Roundup(7.0520) = **7.1 (Alta)**

**Impacto en activos:** A-03 Reportes y comentarios (C, I) y A-02 Datos personales de residentes (C): nombre + apartamento + ausencias anunciadas = riesgo físico.

**Mitigación:** para residentes, toda consulta filtra por dueño en la misma consulta: `obtener_reporte_propio(id)` hace `db.first_or_404(db.select(Reporte).filter_by(id=id, usuario_id=current_user.id))` → **404** (no 403, para no confirmar que el reporte existe); igual en `/reportes/<id>/comentarios`. Prueba automatizada: residente A pide el reporte de B → 404. **Check 3.**

#### H-02 — Residente en rutas `/admin/*` (CWE-862)

**Escenario de explotación**
1. Un residente inicia sesión. El menú no muestra enlaces de administración, pero el residente ve en el HTML (o adivina) la ruta `/admin/usuarios`.
2. Abre `/admin/usuarios`: la vista solo tiene `@login_required` y no comprueba el rol. Ve la lista de residentes con teléfono y correo.
3. Envía el formulario `POST /admin/usuarios` con `rol=admin` y crea una cuenta de administrador para sí mismo.
4. Con esa cuenta cierra reportes ajenos con `POST /admin/reportes/<id>/estado` y desactiva a otros residentes.

**Justificación de cada métrica**

| Métrica | Valor | Por qué |
|---|---|---|
| AV | N | Por HTTPS desde Internet. |
| AC | L | Basta con escribir la URL o repetir la petición con curl; no hay condiciones especiales. |
| PR | L | Requiere una cuenta de residente. |
| UI | N | No interviene nadie más. |
| S | U | El impacto queda dentro de la app. |
| C | H | Acceso a los datos personales de **todos** los residentes en el listado de usuarios (A-02). |
| I | H | Crea cuentas de administrador y cambia el estado de cualquier reporte: control total de la integridad de la app. |
| A | L | Puede desactivar cuentas de residentes, pero no borrar reportes (no existe esa función); la pérdida de disponibilidad es parcial. |

**Cálculo:** ISS = 1 − (0.44)(0.44)(0.78) = 0.8490 · Impact = 6.42 × 0.8490 = 5.4505 · Exploitability = 8.22 × 0.85 × 0.77 × 0.62 × 0.85 = 2.8353 · Base = Roundup(8.2858) = **8.3 (Alta)**

**Impacto en activos:** A-06 Cuenta de administrador (se obtiene una equivalente), A-02 Datos personales, A-03 Reportes.

**Mitigación:** blueprint `admin` con `before_request` que exige sesión y `current_user.rol == "admin"` → 403 + evento `acceso_denegado`; decorador `@rol_requerido("admin")` en cada vista sensible como segunda barrera; rol leído de la base de datos en cada petición; ningún formulario de residente declara `rol`. Prueba automatizada: residente → `/admin/*` → 403. **Check 3.**

#### H-03 — Fuerza bruta en el login (CWE-307)

**Escenario de explotación**
1. El atacante obtiene el correo del admin (por ejemplo, con H-07 o porque aparece en un aviso del edificio): `admin1@example.com`.
2. Lanza un script que envía `POST /login` con una lista de contraseñas comunes y pares filtrados de otros sitios (*credential stuffing*), sin límite de velocidad.
3. Si el admin reutilizó una contraseña o eligió una débil («Edificio2026!»), el script acierta y obtiene la cookie de sesión del administrador.
4. Ya como admin, ve todos los datos personales, crea usuarios y cambia estados.

**Justificación de cada métrica**

| Métrica | Valor | Por qué |
|---|---|---|
| AV | N | `POST /login` es público en Internet. |
| AC | H | El éxito depende de algo que el atacante no controla: que la contraseña del admin sea adivinable o esté en una filtración. Con una contraseña larga y única, el ataque no prospera aunque no haya límite. |
| PR | N | No hace falta cuenta para atacar el login. |
| UI | N | El admin no tiene que hacer nada. |
| S | U | El impacto se queda en la app. |
| C | H | Con la cuenta de admin se leen todos los datos de residentes (A-02). |
| I | H | Puede crear administradores y cambiar cualquier estado. |
| A | L | Puede desactivar residentes; además, el propio ataque puede bloquear la cuenta (T-23), pero el bloqueo es temporal. |

**Cálculo:** ISS = 1 − (0.44)(0.44)(0.78) = 0.8490 · Impact = 6.42 × 0.8490 = 5.4505 · Exploitability = 8.22 × 0.85 × 0.44 × 0.85 × 0.85 = 2.2212 · Base = Roundup(7.6717) = **7.7 (Alta)**

> Nota: muchos análisis puntúan esta debilidad con AC:L (resultado 9.4). Aquí se usa AC:H porque el diseño ya exige contraseñas de 12 caracteres con Argon2id; si esa regla no se cumple, el puntaje real sube.

**Impacto en activos:** A-06 Cuenta de administrador, A-02 Datos personales, A-03 Reportes; indirectamente A-01 (un hash débil cae también fuera de línea).

**Mitigación:** Flask-Limiter `"5 per minute"` por IP en `POST /login`; bloqueo **temporal** de 15 min tras 10 fallos consecutivos con contador en la base de datos; gunicorn con **1 worker** en el plan gratuito de Render, porque con almacenamiento en memoria cada *worker* tiene su propio contador de Flask-Limiter y el límite real se multiplicaría (T-28); Argon2id y mínimo 12 caracteres; eventos `login_fallido` y `cuenta_bloqueada`. **Check 3**; simulación del ataque y evidencia en logs en el **check 7**.

#### H-04 — CSRF en acciones de administración (CWE-352)

**Escenario de explotación**
1. El admin tiene la sesión abierta en PH Reportes y recibe un enlace «Cotización de pintura del edificio» a un sitio controlado por el atacante.
2. La página contiene un formulario oculto que se envía solo: `POST https://<app>.onrender.com/admin/usuarios` con `correo=atacante@example.com`, `rol=admin` y una contraseña elegida por el atacante.
3. El navegador adjunta la cookie de sesión del admin; como la app no exige token CSRF, crea la cuenta.
4. El atacante inicia sesión con su nueva cuenta de administrador. Variante: el formulario oculto apunta a `POST /admin/reportes/15/estado` con `estado=cerrado`.

**Justificación de cada métrica**

| Métrica | Valor | Por qué |
|---|---|---|
| AV | N | La página maliciosa y la app están en Internet. |
| AC | L | Un formulario HTML que se envía solo; no hay condiciones especiales si la app no valida tokens. |
| PR | N | El atacante no necesita ninguna cuenta: usa la sesión de la víctima. |
| UI | R | El admin tiene que visitar la página maliciosa con la sesión abierta. |
| S | U | El impacto queda en la app. |
| C | H | La cuenta de administrador creada le da al atacante lectura de todos los datos de residentes. |
| I | H | Crea administradores y cambia estados en nombre de la víctima. |
| A | L | Con la cuenta creada puede desactivar residentes. |

**Cálculo:** ISS = 1 − (0.44)(0.44)(0.78) = 0.8490 · Impact = 6.42 × 0.8490 = 5.4505 · Exploitability = 8.22 × 0.85 × 0.77 × 0.85 × 0.62 = 2.8353 · Base = Roundup(8.2858) = **8.3 (Alta)**

> Nota: Chrome y Edge tratan por defecto las cookies sin `SameSite` como `Lax`, lo que ya frena muchos POST entre sitios; otros navegadores no lo hacen siempre. Como la app no puede depender del navegador del admin, se mantiene AC:L.

**Impacto en activos:** A-06 Cuenta de administrador, A-03 Reportes, A-02 Datos personales.

**Mitigación:** `CSRFProtect` de Flask-WTF activado globalmente (POST sin token → 400); token en todos los formularios; `SESSION_COOKIE_SAMESITE="Lax"`; ninguna acción que cambie estado por GET; logout por POST. **Check 3.**

#### H-05 — XSS almacenado en descripción o comentarios (CWE-79)

**Escenario de explotación**
1. Un residente crea un reporte con la descripción `Fuga en el baño <script>fetch('/admin/usuarios',{method:'POST',body:…})</script>`.
2. Para que se vea con saltos de línea, la plantilla usa `{{ reporte.descripcion|safe }}` (un patrón típico de código generado con prisa).
3. El admin abre `/admin/reportes/15`. El script se ejecuta en su navegador, con su sesión: lee el token CSRF de la página y crea una cuenta de administrador para el atacante, o copia los datos de residentes visibles en la página.
4. La cookie tiene `HttpOnly`, así que no se roba directamente, pero no hace falta: el script actúa **como** el admin.

**Justificación de cada métrica**

| Métrica | Valor | Por qué |
|---|---|---|
| AV | N | Se inyecta y se ejecuta por HTTPS. |
| AC | L | Basta con escribir HTML en un campo de texto si la salida no se escapa. |
| PR | L | Hace falta una cuenta de residente para crear reportes o comentarios. |
| UI | R | El admin tiene que abrir el reporte para que el script se ejecute. |
| S | C | El componente vulnerable es la app en el servidor, pero el código se ejecuta en el navegador del admin, que es otro componente (otra autoridad de seguridad). |
| C | H | El script lee todo lo que el admin ve, incluidos datos personales de residentes. |
| I | H | Actúa en nombre del admin: crea administradores y cambia estados. |
| A | L | Igual que en H-02: puede desactivar residentes, no borrar reportes. |

**Cálculo:** ISS = 1 − (0.44)(0.44)(0.78) = 0.8490 · Impact (S:C) = 7.52 × (0.8490 − 0.029) − 3.25 × (0.8490 − 0.02)^15 = 5.9713 · Exploitability = 8.22 × 0.85 × 0.77 × 0.68 × 0.62 = 2.2682 · Base = Roundup(1.08 × 8.2395) = Roundup(8.8987) = **8.9 (Alta)**

**Impacto en activos:** A-03 Reportes y comentarios, A-06 Cuenta de administrador, A-02 Datos personales, A-04 Sesión (se usa la sesión del admin aunque no se robe la cookie).

**Mitigación:** autoescape de Jinja2 activo; prohibido `|safe` y `Markup()` sobre datos de usuario (los saltos de línea se muestran con CSS `white-space: pre-line`); longitudes máximas (descripción 2000, comentario 1000); `Content-Security-Policy: default-src 'self'`, que bloquea scripts en línea; job `cabeceras` que falla si la CSP desaparece. **Check 3** (y regla de SonarQube en el **check 4**; vigilancia en el **check 7**).

#### H-06 — `SECRET_KEY` en el código o en la imagen pública (CWE-321)

**Escenario de explotación**
1. Para que la app arranque rápido en local, alguien escribe `app.config["SECRET_KEY"] = "clave-de-desarrollo"` en `config.py`, o sube un `.env` con `SECRET_KEY=…`. El repositorio es público y la imagen de GHCR también.
2. El atacante encuentra el valor en GitHub (o con `docker pull` y revisando las capas de la imagen).
3. Con `flask-unsign` u otra herramienta similar, firma una cookie de sesión con `{"_user_id": "1"}`, el id del admin semilla.
4. La envía a la app y entra como administrador, sin contraseña y sin pasar por el límite de intentos.

**Justificación de cada métrica**

| Métrica | Valor | Por qué |
|---|---|---|
| AV | N | El repo, la imagen y la app son públicos en Internet. |
| AC | L | Leer el valor y firmar una cookie son pasos directos con herramientas públicas. |
| PR | N | No se necesita ninguna cuenta. |
| UI | N | Nadie tiene que hacer nada. |
| S | U | El impacto queda en la app (se suplanta a un usuario de la app). |
| C | H | Como admin, lee todos los datos personales. |
| I | H | Como admin, crea usuarios y cambia estados; puede suplantar a **cualquier** usuario. |
| A | L | Puede desactivar residentes; los reportes no se borran. |

**Cálculo:** ISS = 1 − (0.44)(0.44)(0.78) = 0.8490 · Impact = 6.42 × 0.8490 = 5.4505 · Exploitability = 8.22 × 0.85 × 0.77 × 0.85 × 0.85 = 3.8870 · Base = Roundup(9.3375) = **9.4 (Crítica)**

**Impacto en activos:** A-04 Cookie de sesión y `SECRET_KEY`, A-06 Cuenta de administrador, A-13 Repositorio, A-12 Imagen en GHCR; si el mismo error incluye `DATABASE_URL`, también A-05 y A-08 (aunque la base no acepta conexiones externas, T-20).

**Mitigación:** `SECRET_KEY` aleatoria de 32 bytes (`secrets.token_hex(32)`), leída **solo** de `os.environ`; la app no arranca si falta; `.env` en `.gitignore` y `.dockerignore` (este último también con `.git` y `.github`) (**check 3**); Gitleaks sobre todo el historial, *secret scanning* y *push protection* (**check 5**); valor distinto por entorno en Render (**check 6**). Si se filtra: rotar la clave (invalida todas las sesiones) y registrar el incidente.

#### H-07 — El login revela si un usuario existe (CWE-204)

**Escenario de explotación**
1. El atacante envía `POST /login` con `correo=residente1@example.com` y una contraseña cualquiera: la respuesta dice «contraseña incorrecta».
2. Con `correo=noexiste@example.com` la respuesta dice «usuario no registrado», o responde unos 100 ms más rápido porque no calcula Argon2id.
3. Con un script prueba una lista de correos y arma la lista de cuentas válidas del edificio, que luego usa para H-03 o para *phishing* dirigido a residentes.

**Justificación de cada métrica**

| Métrica | Valor | Por qué |
|---|---|---|
| AV | N | `POST /login` es público. |
| AC | L | Basta con comparar el texto o el tiempo de la respuesta. |
| PR | N | No requiere cuenta. |
| UI | N | No interviene nadie. |
| S | U | El impacto queda en la app. |
| C | L | Solo se revela si un correo está registrado, no otros datos. |
| I | N | No se modifica nada. |
| A | N | No afecta la disponibilidad. |

**Cálculo:** ISS = 1 − (0.78)(1)(1) = 0.22 · Impact = 6.42 × 0.22 = 1.4124 · Exploitability = 8.22 × 0.85 × 0.77 × 0.85 × 0.85 = 3.8870 · Base = Roundup(5.2994) = **5.3 (Media)**

**Impacto en activos:** A-02 Datos personales (el correo es dato personal y usuario de acceso), A-06 Cuenta de administrador (facilita H-03).

**Mitigación:** mensaje único «Correo o contraseña incorrectos.» para usuario inexistente, contraseña errónea o cuenta desactivada; verificación contra un hash Argon2id ficticio cuando el usuario no existe, para igualar los tiempos; mismo código HTTP en todos los casos. **Check 3.**

#### H-08 — Errores con detalles internos (CWE-209)

**Escenario de explotación**
1. El atacante (sin cuenta) o un residente envía `GET /reportes?page=abc` o un formulario con un campo inesperado.
2. La excepción no se maneja; como la imagen se construyó con `FLASK_DEBUG=1` o con el servidor de desarrollo, la respuesta 500 muestra el *traceback*: ruta `/app/ph_reportes/views.py`, versión de Flask y SQLAlchemy, y la consulta SQL con los nombres de tablas y columnas.
3. Con esa información, el atacante busca CVE de esas versiones y afina ataques de inyección contra las columnas reales.

**Justificación de cada métrica**

| Métrica | Valor | Por qué |
|---|---|---|
| AV | N | Por HTTPS. |
| AC | L | Un parámetro mal formado basta para provocar el error. |
| PR | N | Varias rutas que fallan (por ejemplo `/login` con un campo extraño) no requieren sesión. |
| UI | N | No interviene nadie. |
| S | U | El impacto queda en la app. |
| C | L | Se revela información técnica, no datos de residentes. |
| I | N | No se modifica nada. |
| A | N | No afecta la disponibilidad. |

**Cálculo:** ISS = 0.22 · Impact = 1.4124 · Exploitability = 3.8870 · Base = Roundup(5.2994) = **5.3 (Media)**

> Nota: si además queda expuesto el **depurador interactivo de Werkzeug**, el problema deja de ser divulgación y pasa a ser ejecución remota de código (CWE-489 *Active Debug Code*, A02), con un puntaje mucho mayor. Se registra como amenaza aparte (T-29, sección 5) y se previene con el mismo control.

**Impacto en activos:** A-13 Código fuente (estructura interna revelada), A-14 Aplicación en producción (configuración), A-05 de forma indirecta (nombres de tablas).

**Mitigación:** `DEBUG` apagado y gunicorn como servidor (**check 3**, comprobado en Render en el **check 6**); `@app.errorhandler(404)` y `(500)` con plantilla genérica; el error completo va solo al log de Render, sin datos sensibles; validación de tipos de parámetros (`type=int`).

#### H-09 — Dependencia inventada o vulnerable (CWE-1357)

**Escenario de explotación**
1. Un integrante le pide a un agente de IA código para limitar intentos de login; el agente sugiere `pip install` de un paquete con un nombre verosímil que **no existe** en PyPI.
2. Un atacante ya registró ese nombre (*slopsquatting*) con un `setup.py` que, al instalarse, envía las variables de entorno a un servidor externo.
3. El integrante lo añade a `requirements.txt` sin verificarlo. El job `dependencias` y la construcción de la imagen lo instalan; en producción, el código malicioso lee `SECRET_KEY` y `DATABASE_URL` de las variables de entorno de Render.
4. Variante: una versión de Flask o de la imagen base con un CVE crítico conocido se despliega sin escanear.

**Justificación de cada métrica**

| Métrica | Valor | Por qué |
|---|---|---|
| AV | N | El paquete se publica y se descarga por Internet. |
| AC | H | El atacante tiene que anticipar el nombre que el agente va a inventar y esperar a que alguien lo use; no lo controla. |
| PR | N | Publicar en PyPI no requiere ningún privilegio en el proyecto. |
| UI | R | Un integrante tiene que añadir el paquete e instalarlo. |
| S | C | El componente vulnerable es la cadena de dependencias, pero el impacto alcanza al runner de CI, a la imagen en GHCR y a la app en producción. |
| C | H | Lee secretos de entorno y, con ellos, todos los datos. |
| I | H | Ejecuta código arbitrario dentro de la app y de la imagen publicada. |
| A | H | Con ejecución de código puede detener el servicio o borrar los datos de la base. |

**Cálculo:** ISS = 1 − (0.44)(0.44)(0.44) = 0.9148 · Impact (S:C) = 7.52 × (0.9148 − 0.029) − 3.25 × (0.9148 − 0.02)^15 = 6.0477 · Exploitability = 8.22 × 0.85 × 0.44 × 0.85 × 0.62 = 1.6201 · Base = Roundup(1.08 × 7.6678) = Roundup(8.2812) = **8.3 (Alta)**

**Impacto en activos:** A-12 Imagen en GHCR, A-13 Código y workflows, A-08 Variables de entorno de Render (A-04 y A-05), A-07 Token de GitHub si el código corre en el pipeline.

**Mitigación:** antes de añadir cualquier paquete, verificarlo en pypi.org (autor, repositorio enlazado, historial de versiones, descargas) y registrar la verificación en `USO_DE_IA.md` (**check 3**); `requirements.txt` con versiones fijadas; `pip-audit` y Trivy bloqueantes (`--exit-code 1`), Dependabot, Actions fijadas por SHA, SBOM (**check 5**); reescaneo cada 6 h (**check 7**).

#### H-10 — Registro insuficiente de eventos de seguridad (CWE-778)

**Escenario de explotación**
1. Un atacante sin cuenta lanza durante la noche 2 000 intentos contra `POST /login` del admin.
2. La app solo registra las peticiones HTTP genéricas de gunicorn; no hay eventos `login_fallido` ni `cuenta_bloqueada` con el `usuario_id` objetivo.
3. Nadie detecta el ataque. Si tiene éxito (H-03), tampoco queda rastro de qué hizo el atacante como admin: no hay `usuario_creado` ni `cambio_estado`.
4. Días después, un admin niega haber cerrado el reporte 15 y el equipo no puede probar lo contrario (repudio).

**Justificación de cada métrica**

| Métrica | Valor | Por qué |
|---|---|---|
| AV | N | Los ataques que pasan sin registro llegan por Internet. |
| AC | L | El atacante no tiene que hacer nada especial: la ausencia de registro ya está ahí. |
| PR | N | El caso principal (fuerza bruta) no requiere cuenta. |
| UI | N | No interviene nadie. |
| S | U | El impacto queda en la app. |
| C | N | La falta de logs no revela datos por sí misma. |
| I | L | Se pierde la integridad del rastro de auditoría: no se puede reconstruir quién hizo qué. |
| A | N | No afecta la disponibilidad. |

**Cálculo:** ISS = 1 − (1)(0.78)(1) = 0.22 · Impact = 1.4124 · Exploitability = 3.8870 · Base = Roundup(5.2994) = **5.3 (Media)**

> **Limitación de CVSS para fallas de registro:** CVSS mide el impacto **directo** de una vulnerabilidad sobre la confidencialidad, la integridad y la disponibilidad, y el registro insuficiente casi no lo tiene: nadie roba ni altera datos *gracias* a que falte un log. Su efecto real es **agravar** otros hallazgos: un ataque de fuerza bruta (H-03) o un uso indebido de `/admin/*` (H-02) pasa inadvertido, no se puede contener a tiempo y no deja evidencia para investigar ni contra el repudio. Por eso el **puntaje es bajo (5.3) pero la importancia operativa es alta**: sin estos eventos no hay detección ni se puede cumplir el check 7. Su prioridad se decide con el criterio de la sección 4, no solo con el número.

**Impacto en activos:** A-11 Logs de eventos de seguridad (D: no hay detección; I: no hay evidencia), A-06 Cuenta de administrador (un ataque contra ella pasa inadvertido), A-03 (no se prueba quién cambió un estado).

**Mitigación:** logger `seguridad` del módulo `logging` a salida estándar con los eventos del check 1 (`login_exitoso`, `login_fallido`, `cuenta_bloqueada`, `logout`, `usuario_creado`, `usuario_desactivado`, `acceso_denegado`, `reporte_creado`, `comentario_creado`, `cambio_estado`) con actor, objetivo, IP y fecha UTC, datos del usuario con `%r` y sin contraseñas, hashes, cookies ni datos personales; tabla `historial_estado` solo de inserción (**check 3**); revisión de logs en la simulación de incidente (**check 7**).

---

## 4. Priorización

| Prioridad | H-xx | Puntaje CVSS | Criterio | Check |
|---|---|---|---|---|
| 1 | H-06 | 9.4 | Sin autenticación; explotación trivial con herramientas públicas; da acceso de admin a todo; costo casi nulo (variable de entorno + `.gitignore`); hay que hacerlo **antes del primer commit** con código, porque un secreto publicado no se puede «despublicar». | 3 (5, 6) |
| 2 | H-09 | 8.3 | Afecta a todo el sistema (S:C); se introduce el primer día, al crear `requirements.txt`; verificar cada paquete cuesta minutos; y el uso de IA en el check 3 aumenta la probabilidad. | 3 (5, 7) |
| 3 | H-02 | 8.3 | Solo requiere una cuenta de residente; escribir una URL basta; da control de administrador. El mismo trabajo (capa de autorización + pruebas) cierra también H-01. | 3 |
| 4 | H-01 | 7.1 | Autenticado pero trivial; expone nombre, apartamento y ausencias de los residentes (dato muy sensible); se implementa junto con H-02 en la misma capa. | 3 |
| 5 | H-04 | 8.3 | No requiere cuenta del atacante; una sola línea (`CSRFProtect(app)`) protege todos los formularios; debe estar antes de crear la primera vista de administración. | 3 |
| 6 | H-03 | 7.7 | Sin autenticación y contra la cuenta más valiosa (A-06); es el ataque que se simulará en el check 7. El mismo trabajo en `/login` (Flask-Limiter, bloqueo, Argon2id) prepara H-07. | 3 (7) |
| 7 | H-07 | 5.3 | Sin autenticación y fácil, pero de impacto bajo por sí solo; se corrige en la misma vista de login que H-03, con costo muy bajo. | 3 |
| 8 | H-05 | 8.9 | Puntaje alto, pero requiere una cuenta de residente (no hay autorregistro) y que el admin abra el reporte. El control principal (escape automático de Jinja2, prohibido usar el filtro `safe`) **ya viene activo** y su costo es mínimo: en el check 3 se **verifica** que siga así y se añade la CSP, sin bloquear los controles que deben construirse desde cero. | 3 (4, 7) |
| 9 | H-08 | 5.3 | Sin autenticación, pero solo revela información técnica; el control es configuración (`DEBUG` apagado, manejadores 404/500) y se cierra al preparar la app para producción. | 3 (6) |
| 10 | H-10 | 5.3 | No es explotable por sí solo, pero sin él no se detecta H-03 ni se puede hacer el check 7; se implementa a medida que se escriben las vistas (cada evento en su ruta) y se completa al final del check 3. | 3 (7) |

**Criterios usados (además del CVSS):** (1) **exposición**: primero lo que se ataca sin autenticación; (2) **facilidad**: cambiar una URL o leer un repo público frente a necesitar interacción de la víctima; (3) **sensibilidad de los datos de residentes**: nombre + apartamento + ausencias implica riesgo físico; (4) **un control que cierra varios hallazgos** (autorización: H-01 y H-02; login: H-03 y H-07; `DEBUG` y manejadores: H-08 y la amenaza T-29); (5) **costo de implementación**: lo barato y de alto impacto va primero; (6) **dependencia temporal**: lo que se introduce el primer día (secretos, dependencias) no se puede corregir después sin dejar rastro.

**Qué se corrige primero y por qué.** Lo primero son los dos hallazgos que nacen antes de escribir la primera vista: la `SECRET_KEY` (H-06) y las dependencias (H-09). Son los únicos que no se pueden «deshacer» después: un secreto publicado queda en el historial público y un paquete malicioso se ejecuta en el mismo momento en que se instala. Además, son los más baratos: leer la configuración de `os.environ`, añadir `.env` al `.gitignore` y verificar cada paquete en PyPI antes de instalarlo. Después va la capa de control de acceso (H-02 y H-01 juntos) y `CSRFProtect` (H-04), porque protegen los datos de los residentes y la cuenta de administrador, y conviene tenerlas antes de escribir las vistas que protegen, no añadirlas al final.

Luego se endurece el login (H-03 y H-07 en la misma vista), que es lo que se atacará en la simulación del check 7. H-05 queda detrás a pesar de su CVSS de 8.9 porque su control (el escape automático de Jinja2, con prohibido usar `|safe`) ya viene activo y es de costo mínimo: el riesgo solo aparece si alguien lo desactiva. Por eso en el check 3 se **verifica** (revisión de plantillas y CSP) sin bloquear los controles que deben construirse desde cero, como la autorización, CSRF o el límite de intentos. H-08 y H-10 cierran el check 3: la configuración de errores y los eventos de log se completan a medida que existen las rutas, y H-10 es requisito directo del check 7. **Este es el orden de trabajo del check 3.**

---

## 5. Trazabilidad con el check 1

Las tareas citadas son las de la sección 5 del documento del check 1 ([`01-modelo-de-amenazas.md`](01-modelo-de-amenazas.md#5-lista-de-tareas-para-el-check-3)), con el bloque entre corchetes.

| H-xx | T-xx | A-xx | Tarea del check 3 (sección 5 del check 1) |
|---|---|---|---|
| H-01 | T-16 | A-03, A-02 | [Control de acceso] Filtrar por dueño todas las consultas de residente: `filter_by(id=id, usuario_id=current_user.id).first_or_404()`. · Pruebas automatizadas: residente A no ve el reporte de B (404). |
| H-02 | T-24, T-05, T-25 | A-06, A-02, A-03 | [Control de acceso] Decorador `@rol_requerido("admin")` y `before_request` del blueprint `admin` → 403. · Leer el rol de la base de datos en cada petición. · Ningún formulario de residente declara `rol`. · Validar el cambio de estado contra la lista blanca. · Prueba: residente no accede a `/admin/*` (403). |
| H-03 | T-01, T-23 | A-06, A-01, A-02, A-03 | [Autenticación] Argon2id con `argon2-cffi`. · Contraseñas de al menos 12 caracteres. · Bloqueo temporal de 15 min tras 10 fallos. · Al menos dos cuentas de administrador. · [CSRF y límite de intentos] Flask-Limiter `"5 per minute"` por IP en POST `/login`. |
| H-04 | T-09 | A-06, A-03, A-02 | [CSRF y límite de intentos] Activar `CSRFProtect` de Flask-WTF globalmente; ninguna acción que cambie estado por GET. · [Sesiones] Cookie `SameSite="Lax"`; logout real por POST. |
| H-05 | T-08 | A-03, A-04, A-06, A-02 | [Validación de entradas] Mantener el autoescape de Jinja2 y no usar el filtro `safe` de Jinja2 ni `Markup()`. · Longitudes máximas por campo. · Cabecera `Content-Security-Policy` restrictiva y HSTS. |
| H-06 | T-04, T-18 | A-04, A-06, A-12, A-13 (A-05, A-08) | [Sesiones] Leer `SECRET_KEY` solo de `os.environ` y abortar el arranque si falta. · [Errores y secretos] Toda la configuración sensible solo desde variables de entorno; `.env` en `.gitignore`. |
| H-07 | T-17 | A-02, A-06 | [Autenticación] Mensaje único «Correo o contraseña incorrectos.». · Verificar contra un hash ficticio cuando el usuario no existe. |
| H-08 | T-17, T-19 | A-13, A-14, A-05 | [Errores y secretos] `DEBUG` apagado en producción y gunicorn como servidor. · Manejadores de error 404 y 500 con plantilla genérica, sin stack trace. |
| H-09 | T-11, T-12 | A-12, A-13, A-08, A-07 | [Dependencias] Verificar en pypi.org cada paquete (autor, repositorio, actividad) antes de instalarlo y fijar versiones en `requirements.txt`. Tarea añadida a la sección 5 del check 1 a partir de este análisis. |
| H-10 | T-13, T-15 | A-11, A-06, A-03 | [Logs] Logger `seguridad` con los eventos `login_exitoso`, `login_fallido`, `cuenta_bloqueada`, `logout`, `usuario_creado`, `usuario_desactivado`, `acceso_denegado`, `reporte_creado`, `comentario_creado`, `cambio_estado`. · Logs con actor, objetivo, IP y fecha UTC, sin datos sensibles. · Tabla `historial_estado` solo de inserción. |

### Amenazas que faltaban en la matriz STRIDE

Este análisis encontró tres amenazas que la matriz del check 1 no recogía de forma explícita. Ya se añadieron a la matriz de [`01-modelo-de-amenazas.md`](01-modelo-de-amenazas.md#4-matriz-stride), y la tarea de T-28 (gunicorn con 1 worker) se añadió a la sección 5 de ese documento:

| ID | STRIDE | Amenaza (escenario concreto de ataque) | Elemento / flujo del DFD | Activo afectado | Mitigación concreta y verificable | Check |
|---|---|---|---|---|---|---|
| T-27 | S — Suplantación | Fallo abierto: el contador de bloqueo del login está dentro de un `try/except` que ignora errores; cuando la base de datos tarda en despertar (plan gratuito), la excepción se traga y el login sigue sin contar fallos; o Flask-Limiter se configura para ignorar los errores de su almacenamiento y deja de limitar. Origen: OWASP A10, CWE-636. | P1, F2, F6 | A-06 | Ante cualquier excepción en un control de seguridad, se niega la petición (fallo cerrado) y se registra el error; prohibido `except: pass` en autenticación y autorización; prueba que simula un error de base de datos en `/login` y espera un rechazo. | 3 |
| T-28 | S — Suplantación | El límite `"5 per minute"` de Flask-Limiter usa almacenamiento en memoria (`memory://`) y gunicorn arranca varios *workers*: cada uno lleva su propio contador y el límite real es 5 × número de *workers*, lo que debilita la defensa contra H-03. | P1, F1, F2 | A-06, A-01 | gunicorn con **1 worker** (`--workers 1`) en el plan gratuito de Render, para que haya un único contador; el bloqueo por cuenta usa el contador en la base de datos, que no depende del almacenamiento del limitador; la simulación del check 7 comprueba que el 429 llega al sexto intento. Mejora futura si se escala a varios *workers*: almacenamiento compartido en Redis para Flask-Limiter. | 3, 7 |
| T-29 | E — Elevación de privilegios | Depurador interactivo de Werkzeug expuesto en producción por `FLASK_DEBUG=1` o por usar `flask run`: un atacante provoca un error y obtiene una consola Python en el servidor (ejecución remota de código). T-17 cubre la divulgación del *traceback*, pero no la ejecución de código. Origen: OWASP A02, CWE-489. | P1, P2, P3, TB1 | A-14, A-08, A-05 | Imagen con `CMD` de gunicorn, nunca `flask run`; `FLASK_DEBUG` no definido en Render; la app se niega a arrancar si `app.debug` es `True` en producción; comprobación en el check 6 de que un error devuelve la página 500 genérica. | 3, 6 |

---

## 6. Referencias

- OWASP Foundation — *OWASP Top 10:2025*: <https://owasp.org/Top10/2025/> (redirige a <https://top10.owasp.org/2025>). Páginas de categoría A01 a A10 y su *List of Mapped CWEs*.
- MITRE — *Common Weakness Enumeration (CWE)*: <https://cwe.mitre.org>. Entradas usadas: CWE-639, CWE-862, CWE-285, CWE-307, CWE-352, CWE-79, CWE-321, CWE-798, CWE-540, CWE-204, CWE-209, CWE-1357, CWE-1395, CWE-829, CWE-778, CWE-636, CWE-489, CWE-117, CWE-918 (`https://cwe.mitre.org/data/definitions/<ID>.html`).
- FIRST — *Common Vulnerability Scoring System v3.1: Specification Document*: <https://www.first.org/cvss/v3.1/specification-document>.
- FIRST — *CVSS v3.1 Calculator*: <https://www.first.org/cvss/calculator/3.1>.
- Check 1 del proyecto — [`docs/01-modelo-de-amenazas.md`](01-modelo-de-amenazas.md).
- UTP, Aplicaciones Seguras — *Proyecto integrador: del diseño a la operación* (`docs/enunciado.pdf`), sección CHECK 2.
