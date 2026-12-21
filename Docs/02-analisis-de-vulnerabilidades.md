# Check 2 — Análisis de vulnerabilidades

**Aplicación:** NUK Expedientes
**Referencia:** OWASP Top 10:2025 (versión vigente), CWE y CVSS v3.1
**Relación con el Check 1:** cada hallazgo apunta a la amenaza STRIDE (T01–T15) de la que nace en `01-modelo-de-amenazas.md`.

> Estos hallazgos se anticipan durante el diseño: describen cómo podría fallar la aplicación si no se implementa el control. En los Checks 3 y 4 se verifica que cada uno quedó cerrado.

---

## 1. Revisión contra el OWASP Top 10:2025

| # | Categoría | ¿Aplica? | Cómo podría explotarse en NUK Expedientes | Control que la previene |
|---|---|---|---|---|
| A01 | Broken Access Control | **Sí** | Un estudiante cambia el id en `/expedientes/<id>` y lee el de otro; un docente califica un curso que no dicta; un estudiante entra a `/admin` | Autorización en el servidor por rol y por objeto, denegar por defecto, pruebas de acceso entre usuarios |
| A02 | Security Misconfiguration | **Sí** | Modo debug activo en Render, cookies sin `Secure`, cabeceras de seguridad ausentes, cuenta admin con contraseña por defecto | `DEBUG=False`, cabeceras (CSP, HSTS, `X-Content-Type-Options`), configuración por variables de entorno, sin credenciales por defecto |
| A03 | Software Supply Chain Failures | **Sí** | Paquete inventado por un agente de IA y registrado por un atacante (*slopsquatting*); dependencia con CVE conocida; imagen base desactualizada | Verificar cada paquete, `pip-audit`, Dependabot, Trivy, SBOM, Actions fijadas por SHA |
| A04 | Cryptographic Failures | **Sí** | Contraseñas con MD5/SHA-1 o sin sal; tráfico sin TLS; `SECRET_KEY` débil que permite falsificar sesiones | Argon2id o bcrypt, solo HTTPS (TLS de Render), clave aleatoria larga en variable de entorno |
| A05 | Injection | **Sí** | `' OR '1'='1` en el login o en el buscador de estudiantes; HTML o script en el campo de observaciones (XSS almacenado) | ORM o consultas parametrizadas, validación con lista permitida, escape automático de plantillas (Jinja2) |
| A06 | Insecure Design | **Sí** | Un solo rol con demasiado poder; cuentas sin límite de intentos; el administrador puede calificar y borrar rastros | Modelo de amenazas (Check 1), separación de funciones, límites de tasa, auditoría de acciones administrativas |
| A07 | Authentication Failures | **Sí** | Fuerza bruta, *credential stuffing*, contraseñas débiles, sesión que no se invalida al cerrar sesión, mensajes que revelan si el usuario existe | Límite de 5 intentos por minuto, política de contraseñas, regenerar y expirar sesión, mensaje único de error |
| A08 | Software or Data Integrity Failures | **Sí** | Pipeline que despliega una imagen distinta de la aprobada; Actions sin fijar a un SHA; cambios a `main` sin revisión | Ruleset en `main`, PR aprobado por otro integrante, Actions por SHA, desplegar la imagen exacta aprobada |
| A09 | Security Logging and Alerting Failures | **Sí** | Un ataque de fuerza bruta o un cambio de nota pasa sin dejar rastro; los logs guardan contraseñas | Registro de eventos de seguridad sin datos sensibles, auditoría de notas y roles, `monitoreo.yml` y alertas por correo |
| A10 | Mishandling of Exceptional Conditions | **Sí** | Una excepción sin controlar muestra la traza al usuario o deja la operación a medias, por ejemplo una nota guardada sin su registro de auditoría | Manejadores de error globales con mensaje genérico, transacciones atómicas, que ante un error se deniegue el acceso (*fail closed*) |

---

## 2. Hallazgos concretos

Puntaje CVSS v3.1 calculado con la fórmula oficial a partir del vector.

| ID | Hallazgo | OWASP | CWE | Vector CVSS v3.1 | Puntaje | Severidad | Amenaza |
|---|---|---|---|---|---|---|---|
| H1 | **IDOR de lectura:** un estudiante ve el expediente de otro cambiando el id en la URL | A01 | CWE-639 | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | **6.5** | Media | T08 |
| H2 | **IDOR de escritura:** un docente modifica notas de un curso que no dicta | A01 | CWE-639 | `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N` | **6.5** | Media | T04 |
| H3 | **Falta de control de rol:** un estudiante entra a rutas de administrador | A01 | CWE-862 | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | **8.8** | Alta | T13 |
| H4 | **Asignación masiva:** enviar `rol=admin` al editar el perfil eleva privilegios | A01 / A06 | CWE-915 | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | **8.8** | Alta | T14 |
| H5 | **Fuerza bruta sin límite** en el inicio de sesión | A07 | CWE-307 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | **9.1** | Crítica | T01 |
| H6 | **Inyección SQL** en el buscador de expedientes | A05 | CWE-89 | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` | **8.1** | Alta | T03 |
| H7 | **Errores con detalle interno** por modo debug activo | A02 / A10 | CWE-209 | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | **5.3** | Media | T09 |
| H8 | **Secreto publicado en el repositorio** (token, `SECRET_KEY`, URL de BD) | A02 / A04 | CWE-798 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | **9.8** | Crítica | T10 |
| H9 | **Dependencia maliciosa o vulnerable** (incluye paquete inventado por IA) | A03 | CWE-829 | `AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:H` | **8.3** | Alta | T05 |
| H10 | **CSRF:** una página externa hace que un administrador autenticado cambie roles | A01 | CWE-352 | `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N` | **6.5** | Media | T15 |

### Justificación de los vectores

- **H1 y H2:** exigen cuenta (`PR:L`) y solo cambiar un valor en la petición (`AC:L`). El IDOR de lectura solo afecta la confidencialidad (`C:H`); el de escritura, la integridad (`I:H`).
- **H3 y H4:** una cuenta de estudiante basta (`PR:L`), pero el resultado es control total de la aplicación, con impacto alto en las tres propiedades.
- **H5:** no requiere cuenta (`PR:N`). El impacto es alto en confidencialidad e integridad porque permite tomar cuentas; no afecta la disponibilidad (`A:N`).
- **H6:** se asume que el buscador exige sesión (`PR:L`). Permite leer y modificar datos (`C:H/I:H`).
- **H7:** solo revela información interna limitada (`C:L`), por eso el puntaje es bajo, aunque facilita otros ataques.
- **H8:** cualquiera que vea el repositorio público lo explota, sin cuenta ni interacción.
- **H9:** complejidad alta (`AC:H`) porque depende de que el equipo instale el paquete, que requiere acción (`UI:R`). El alcance cambia (`S:C`) porque el código malicioso se ejecuta en el entorno de build y despliegue.
- **H10:** requiere que la víctima visite la página del atacante (`UI:R`).

---

## 3. Priorización

El orden no sale solo del puntaje: combina el CVSS, la facilidad de explotación y el daño al negocio. En un sistema de notas, perder la confidencialidad o la integridad de los expedientes es el peor resultado, por eso los IDOR suben aunque su CVSS sea medio.

| Prioridad | Hallazgo | Por qué se corrige en ese orden |
|---|---|---|
| 1 | **H8** Secreto en el repositorio | Puntaje más alto, lo explota cualquiera sin esfuerzo, y además se penaliza en la calificación. Se previene desde el primer commit con `.gitignore` y Gitleaks |
| 2 | **H5** Fuerza bruta sin límite | Permite tomar cuentas de docentes y administradores. Es un control barato de implementar |
| 3 | **H3, H4** Control de rol y asignación masiva | Elevación total de privilegios desde una cuenta común |
| 4 | **H1, H2** IDOR de lectura y escritura | Son el riesgo central del negocio: confidencialidad e integridad de las notas |
| 5 | **H6** Inyección SQL | Se evita desde el diseño con ORM o consultas parametrizadas |
| 6 | **H9** Dependencias | Se cubre con el pipeline del Check 5, pero se vigila desde la primera instalación |
| 7 | **H10** CSRF | Menor probabilidad: requiere engañar a un administrador. Se cierra con el token CSRF y `SameSite` |
| 8 | **H7** Errores detallados | Bajo impacto directo; se cierra con `DEBUG=False` al desplegar |

Los hallazgos 1 a 5 deben estar resueltos en el Check 3.
