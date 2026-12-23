# Uso de agentes de IA — PH Reportes

Declaración pedida en la **sección C** del enunciado del Proyecto Integrador (Aplicaciones Seguras, UTP):
herramientas usadas, para qué tareas, prompts representativos, qué se corrigió de lo que generó el agente
y cómo se aplicaron las reglas.

---

## 1. Herramientas usadas

| Herramienta | Cómo se usó | Modelo |
|---|---|---|
| **Claude Code** (extensión de Visual Studio Code) | Agente con acceso al repositorio local: lee los documentos y el código, propone y escribe cambios en una rama, ejecuta las pruebas y entrega una lista de verificación para revisar. No hace commit ni push sin la revisión del equipo (regla de `CLAUDE.md`). | El indicado en la interfaz de la extensión; los commits generados con su ayuda llevan la línea `Co-Authored-By: Claude Opus 5.5`. |

**Herramientas por integrante** (completar por el equipo):

| Integrante | Herramientas de IA usadas | Para qué |
|---|---|---|
| saya0179 | Claude (Anthropic), en conversación de chat | Entender el enunciado y el reparto de tareas; preparar el entorno local (Python, entorno virtual, Docker); integrar el historial de commits del repositorio anterior en este; escribir y probar el endpoint `/health` y el soporte de proxy (`ProxyFix`) para Render (PR #19); guía de GitHub, SonarQube Cloud y Render. Verificó a mano: ejecutó las 138 pruebas en su equipo, revisó el diff en GitHub Desktop y siguió los checks del pipeline en el PR. |
| NolmanBr | Google Antigravity con Gemini | Para encontrar errores en el pipeline y analizar el código con SonarQube. |
| KathiaB18 | Claude Code (extensión de Visual Studio Code, Anthropic) | Entender la estructura del repositorio y cómo ejecutar la aplicación en local (entorno virtual, usuarios semilla ficticios); resolver los avisos de importación de Pylance en VS Code; rediseñar la interfaz con criterios de UX/UI y accesibilidad (plantillas Jinja2, `estilos.css`, macros en `_ui.html`, diseño adaptable y modo oscuro, sin estilos ni scripts en línea para respetar la CSP) y pasar al español los mensajes de validación de `formularios.py` sin cambiar las reglas (PR #22); validar la descripción del PR (todos los formularios POST conservan el token CSRF y ninguna plantilla usa el filtro `safe`); auditoría de solo lectura del avance contra el enunciado y la guía del pipeline. Las 138 pruebas pasaron después de los cambios y el PR #22 fue revisado y aprobado por otro integrante antes del merge. |

---

## 2. Para qué tareas se usó

| Tarea | Check | Resultado en el repositorio |
|---|---|---|
| Modelado de amenazas: descripción, activos, DFD con fronteras de confianza, matriz STRIDE y lista de tareas | 1 | [docs/01-modelo-de-amenazas.md](docs/01-modelo-de-amenazas.md), [docs/img/dfd.png](docs/img/dfd.png) |
| Análisis de vulnerabilidades: revisión OWASP Top 10:2025, hallazgos con CWE y CVSS 3.1, priorización y trazabilidad | 2 | [docs/02-analisis-de-vulnerabilidades.md](docs/02-analisis-de-vulnerabilidades.md) |
| Generación de código por sesiones: A autenticación, B reportes y control de acceso, C entradas y CSRF, D errores, fallo cerrado y logs | 3 | `app/`, `gunicorn.conf.py`, `run.py` (PR #3 a #6) |
| Pruebas automatizadas (pytest, 130 pruebas) | 3 | `tests/` |
| Documentación del check 3 y esta declaración | 3 | [docs/03-controles.md](docs/03-controles.md), `USO_DE_IA.md` |

Cada tarea se pidió con un prompt escrito por el equipo y guardado en [docs/prompts/](docs/prompts/), para que quede
registro de qué se pidió exactamente.

---

## 3. Prompts representativos

Los prompts completos están en el repositorio. Todos siguen la misma estructura: contexto (qué leer primero),
entregable, requisitos de seguridad explícitos, reglas y una **verificación final** que el agente debe marcar con evidencia.

1. **[docs/prompts/check1.md](docs/prompts/check1.md) — Modelo de amenazas.**
   Pide diseñar PH Reportes «pensando como atacante» antes de escribir código: activos, DFD con fronteras TB1–TB4 y una matriz STRIDE con al menos 2 amenazas por categoría.
   Exige mitigaciones concretas y verificables (por ejemplo «límite de 5 intentos por minuto en /login») y lista 14 escenarios obligatorios.
2. **[docs/prompts/check2.md](docs/prompts/check2.md) — Análisis de vulnerabilidades.**
   Pide revisar las 10 categorías del OWASP Top 10:2025 contra la app y documentar al menos 5 hallazgos con CWE real y vector CVSS 3.1 completo.
   Prohíbe inventar CWE o puntajes: el agente debe mostrar el cálculo de cada puntaje y marcar POR VERIFICAR lo dudoso.
3. **[docs/prompts/check3a.md](docs/prompts/check3a.md) — Autenticación segura (check 3, sesión A).**
   Pide la estructura base y el login con Argon2id, cookie HttpOnly/Secure/SameSite, 5 intentos por minuto, bloqueo tras 10 fallos y mensaje único (CWE-204), siguiendo el tip del enunciado de pedir la seguridad de forma explícita.
   Antes de instalar nada, el agente debía mostrar una tabla de dependencias verificadas en pypi.org.

Resto de prompts del check 3: [check3b.md](docs/prompts/check3b.md) (reportes y control de acceso),
[check3c.md](docs/prompts/check3c.md) (entradas, CSRF y XSS), [check3d.md](docs/prompts/check3d.md) (errores, secretos y logs)
y [check3e-docs.md](docs/prompts/check3e-docs.md) (esta documentación).

---

## 4. Qué se tuvo que corregir de lo que generó el agente

### 4.1 Checks 1 y 2 (documentación)

| Qué generó el agente | Corrección | Evidencia |
|---|---|---|
| CWE poco precisos en los hallazgos: CWE-285 (*Improper Authorization*) en H-02, CWE-798 (*Use of Hard-coded Credentials*) en H-06 y CWE-829 (*Inclusion of Functionality from Untrusted Control Sphere*) en H-09 | Se cambiaron por CWE-862 (*Missing Authorization*), CWE-321 (*Use of Hard-coded Cryptographic Key*) y CWE-1357 (*Reliance on Insufficiently Trustworthy Component*), que describen mejor cada escenario | Corregido en la revisión antes del commit; la justificación quedó en [docs/02, «CWE distintos a los sugeridos»](https://github.com/NolmanBr/Proyecto_Integrador_Web_NUK_V2/blob/f3352e04691dee27522cc1815f0f5f3cc54e9698/docs/02-analisis-de-vulnerabilidades.md#L156-L160) |
| Datos del plan gratuito de Render marcados como POR VERIFICAR | Se resolvieron consultando la documentación oficial de Render (bases de datos, plan gratuito, logs) | Sección «Referencias» y riesgos R-01 y R-03 de [docs/01](docs/01-modelo-de-amenazas.md#6-riesgos-aceptados-o-residuales) |
| La matriz STRIDE del check 1 no cubría fallo abierto, el límite en memoria con varios *workers* ni el depurador de Werkzeug | Se agregaron las filas T-27, T-28 y T-29 a partir del análisis del check 2 | Commit `5080eb8` (total de amenazas de 26 a 29) |
| Tablas Markdown rotas porque el texto incluía el filtro de Jinja2 escrito con la barra vertical (`\|safe`), que GitHub interpreta como separador de columna | Se reescribió el texto («el filtro `safe`») o se escapó la barra | [docs/01](docs/01-modelo-de-amenazas.md), fila T-08 |
| `docs/img` y `docs/evidencias` creados como archivos vacíos en lugar de carpetas | Se crearon como carpetas con `.gitkeep` | `docs/img/.gitkeep`, `docs/evidencias/.gitkeep` |

### 4.2 Check 3 (código y alineación de documentos)

| Qué generó el agente / qué faltaba | Corrección | Evidencia |
|---|---|---|
| Los documentos 01 y 02 usaban nombres que no coincidían con el código: rol `administrador` (en el código es `admin`), mensaje «Usuario o contraseña incorrectos» (en el código, «Correo o contraseña incorrectos.»), campo `autor_id` (es `usuario_id`), ruta `POST /reportes` (es `/reportes/nuevo`), parámetro `?pagina=` (es `?page=`) y la API antigua `Reporte.query…first_or_404()` | Se alinearon los documentos con el código real para que la defensa y los enlaces sean coherentes | Commits `652712f` (sesión A) y `21e46d8` (sesión B) |
| El plan de la sesión C no incluía la búsqueda de texto `?q=`, que sí estaba en la matriz (T-07) | Se añadió la sección 8 al prompt de la sesión C: `ilike` parametrizado, comodines escapados, máximo 100 caracteres y pruebas de inyección | Commit `21e46d8` (`docs/prompts/check3c.md`) |
| El comando `flask crear-usuario` (sesión A) validaba el correo solo comprobando que tuviera «@» | Se usa el mismo patrón `PATRON_CORREO` que el formulario web | Commit `de3fb6f` (`app/cli.py`) |
| El arranque de producción estaba solo como comando comentado en `run.py` | Se pasó a `gunicorn.conf.py` (1 worker, *timeout* 30) con un bloqueo que impide arrancar con `FLASK_DEBUG` activo | Commits `d503516` y `e726357` |
| La revisión de la sesión E encontró dos controles implementados pero sin prueba automatizada: la fijación de sesión (T-03) y la verificación contra el hash ficticio con un correo inexistente (T-17, CWE-204) | Se agregaron `test_login_descarta_la_sesion_previa_fijacion` y `test_correo_inexistente_verifica_contra_hash_ficticio`. Para confirmar que no pasan por casualidad, se **rompió el control a propósito** en una copia local sin commit: sin `session.clear()` antes de `login_user()` la prueba de fijación falló (el valor `marcador` sobrevivía al login), y sin la llamada a `verificar_password(HASH_FICTICIO, …)` falló la del hash ficticio; luego se restauró `app/auth.py` con git | Commit `72f7ce2` (PR #8) |

### 4.3 Correcciones del equipo

_Espacio para que cada integrante agregue lo que corrigió o rechazó de lo que propuso el agente (cambios pedidos en la
revisión de los PR, código que no se entendía, decisiones que se tomaron distinto)._

| Integrante | Qué propuso el agente | Qué se corrigió y por qué | Evidencia (commit, PR o archivo) |
|---|---|---|---|
| saya0179 | La primera versión de la prueba de `/health` esperaba que un `POST /health` respondiera 405 | La aplicación niega por defecto toda ruta no pública y redirige a `/login` (302). La prueba se corrigió para comprobar ese comportamiento real, que es el que documenta T-01 | PR #19, `tests/test_health.py` |
| saya0179 | Una primera aplicación de ejemplo («NUK Expedientes») en otro repositorio, sin relación con el modelo de amenazas del equipo | Se descartó y se cerró su PR sin fusionar; se trabajó solo sobre este repositorio, para que código, documentos y defensa sean coherentes | PR #9 del repositorio anterior (cerrado sin merge) |
| | | | |

---

## 5. Cómo se aplicaron las reglas de la sección C

| Regla | Cómo se cumplió |
|---|---|
| **1. El equipo responde por cada línea** | Cada sesión se hizo en su propia rama y entró a `main` por pull request (#1 a #6) después de revisarla; el complemento de gunicorn de la sesión D se integró después con el merge `e726357`, y las dos pruebas agregadas en la sesión E entraron por el PR #8. Cada prompt termina con una verificación final con evidencia (archivo:línea, salida de `pytest`) y pide al agente señalar qué partes revisar con cuidado o entender bien para la defensa. El código lleva comentarios con la amenaza que mitiga (`# T-01 / H-03: …`) para poder explicarlo. |
| **2. Nada sensible en el chat** | Al agente no se le pasaron secretos, tokens, archivos `.env` ni datos personales. Solo datos ficticios (`@example.com`). Las contraseñas de prueba y de los usuarios semilla se generan con `secrets` y no se escriben en archivos; la `SECRET_KEY` de las pruebas también es aleatoria; `.env` está en `.gitignore`. |
| **3. Verificar las dependencias** | Antes de instalar, el agente debía mostrar cada paquete con su enlace de PyPI; el equipo confirmó nombre exacto, proyecto oficial, repositorio y mantenimiento, y fijó las versiones en `requirements.txt`. Tabla completa: [docs/03-controles.md, sección 5](docs/03-controles.md#5-dependencias-verificadas-en-pypi). |
| **4. Sin excepciones en los controles** | El código generado con IA pasará por el mismo SonarQube (check 4) y el mismo pipeline (check 5) que el resto, sin `continue-on-error`, sin `--exit-code 0` y sin bypass del ruleset (regla de `CLAUDE.md`). Las 130 pruebas cubren los controles del código generado. |
| **5. Declararlo** | Este archivo, en la raíz del repositorio, con los prompts guardados en [docs/prompts/](docs/prompts/). |
