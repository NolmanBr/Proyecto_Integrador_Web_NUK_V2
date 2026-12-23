# Informe final — PH Reportes (equipo NUK)

Proyecto Integrador «Del diseño a la operación» · Aplicaciones Seguras · UTP Panamá
Integrantes: saya0179, NolmanBr, KathiaB18 · Repositorio: https://github.com/NolmanBr/Proyecto_Integrador_Web_NUK_V2
Aplicación en producción: https://phreportes.onrender.com

---

## 1. La aplicación

**PH Reportes** es una aplicación web para un edificio de propiedad horizontal. Los **residentes** presentan reportes de incidencias (daños, ruidos, áreas comunes) y consultan solo los suyos. La **administración** ve todos los reportes, cambia su estado, gestiona usuarios y consulta el historial.

- **Tecnología:** Python 3.12, Flask, SQLAlchemy, PostgreSQL, gunicorn, contenedor Docker.
- **Roles:** `residente` y `admin`, con permisos distintos.
- **Datos que merecen protección:** credenciales, reportes con datos de apartamentos y el historial de acciones. Todos los datos del proyecto son ficticios.

## 2. Cómo viaja un cambio a producción

1. Una rama y un *pull request* hacia `main`.
2. El *ruleset* `proteger-main` exige **una aprobación de otra persona** y los checks `sast`, `secretos`, `dependencias` e `imagen`. No hay bypass.
3. Con el merge, el pipeline repite los controles y construye la imagen.
4. El job `publicar` queda **esperando la aprobación** de un revisor del environment `production`. Quien lanzó la ejecución no puede aprobarla (*Prevent self-review*).
5. Aprobado, `publicar` sube la imagen a GHCR etiquetada con el SHA del commit, genera el SBOM y llama al Deploy Hook de Render con **esa imagen exacta**.

## 3. Decisiones de seguridad más importantes

| Decisión | Por qué | Dónde se ve |
|---|---|---|
| **Modelar antes de programar** (STRIDE, DFD, OWASP/CWE/CVSS) | Los controles salen de amenazas concretas (T-xx) y hallazgos (H-xx), no de intuición | `docs/01`, `docs/02` |
| **Denegar por defecto**: toda ruta exige sesión salvo login y `/health` | Una ruta nueva olvidada queda protegida | `docs/03-controles.md` |
| **Autorización en el servidor, por rol y por objeto** (un residente no ve reportes ajenos: 404) | Evita el acceso roto, el riesgo número uno de OWASP | `docs/03-controles.md`, pruebas |
| **Contraseñas con Argon2id**, mensaje de error único y hash ficticio | Resistencia a robo de base de datos y a enumeración de usuarios | `docs/03-controles.md` |
| **Límite de intentos y CSRF global**, cookie HttpOnly/Secure/SameSite | Frena fuerza bruta y falsificación de peticiones | código y pruebas |
| **Errores genéricos, fallo cerrado y bloqueo de DEBUG en producción** | No filtrar detalles internos | `gunicorn.conf.py`, `app/__init__.py` |
| **Secretos solo como variables de entorno** y escaneo con Gitleaks | Un secreto en el repo se penaliza y es difícil de recuperar | pipeline, `docs/06-nube.md` |
| **Pipeline con controles que no se pueden apagar** (SAST, secretos, dependencias, Trivy, SBOM, Actions fijadas por SHA) | La seguridad es parte del proceso, no una revisión final | `.github/workflows/pipeline.yml` |
| **Aprobación humana antes de producción** | Ningún cambio llega a la nube sin que otra persona lo revise | `docs/06-nube.md`, `docs/evidencias/` |
| **Despliegue de la imagen exacta del commit** (no «lo último») | Trazabilidad: se sabe qué hay en producción | ejecución #52 |

## 4. Resultados verificables

| Medida | Resultado |
|---|---|
| Pruebas automatizadas | 138 pruebas en verde |
| SonarQube Cloud | Quality Gate aprobado; 0 issues; 0 hotspots sin revisar; cobertura 97,4 %; duplicación 0,0 % |
| Bandit | 0 hallazgos |
| Gitleaks, pip-audit, Trivy | Sin hallazgos que bloqueen |
| Ruleset de `main` | Activo, sin bypass |
| Despliegue | Hecho por el pipeline tras aprobación (ver `docs/06-nube.md`) |

Sonar no encontró nada que corregir. En `docs/04-sast.md` el equipo documentó, con el antes y el después, **tres mejoras que salieron de su propia revisión**, y dejó dicho claramente que Sonar no las detectó.

## 5. Monitoreo y respuesta a incidentes

El workflow `monitoreo.yml` vigila `/health`, las cabeceras de seguridad y reescanea con Trivy
la imagen en producción, programado cada 6 horas y también ejecutable a mano. Un fallo en
cualquiera de los tres envía alerta por correo a quien lo creó o editó.

**Incidente simulado:** se atacó con fuerza bruta el propio inicio de sesión (cuenta ficticia),
con un script propio. El bloqueo por cuenta (10 fallos → 15 minutos) **funcionó**: quedó
registrado en los logs de Render el cambio de motivo de `contrasena_incorrecta` a
`cuenta_bloqueada` exactamente en el intento número 11. El límite de 5 intentos por minuto
por IP **no se activó**: investigamos la causa (la IP que ve la aplicación cambia entre
peticiones, por cómo Render maneja sus proxies internos), intentamos dos correcciones y,
al confirmar en la comunidad de Render que su infraestructura no tiene un número fijo de
saltos, documentamos la limitación en vez de seguir ajustando a ciegas. El ataque quedó
igualmente contenido por el bloqueo de cuenta. Línea de tiempo completa, logs y evidencia en
[docs/07-incidente.md](docs/07-incidente.md).

## 6. Riesgos que quedan abiertos y cómo los atenderíamos

| Riesgo | Estado | Plan |
|---|---|---|
| Límite de intentos en memoria, con un solo worker | Aceptado con una instancia | Usar Redis si hay varias instancias |
| Sin 2FA para los usuarios de la aplicación | No implementado | TOTP para el rol `admin` |
| Sin migraciones de base de datos (`create_all`) | Aceptado en esta etapa | Alembic/Flask-Migrate |
| Plan gratuito de Render: suspensión por inactividad, base de datos que expira a los 30 días, sin shell | Limitación del plan | Plan de pago y copias de seguridad programadas |
| Dependabot con PR pendientes | Sin atender | Revisarlos y fusionarlos con el mismo flujo de aprobación |
| Observabilidad limitada a logs de Render | Aceptado | Centralizar logs y alertas |
| Un secreto de entorno depende de la cuenta de Render y de GitHub | Riesgo de proveedor | 2FA en ambas cuentas, rotación periódica |

## 7. Lecciones del uso de IA

Detalle completo en [`USO_DE_IA.md`](USO_DE_IA.md). Lo más importante que aprendimos:

- **La IA acelera, pero el equipo responde por cada línea.** Pedimos el código por sesiones y con prompts guardados en `docs/prompts/`, y lo revisamos antes de aceptarlo.
- **Se equivoca con seguridad.** Un test generado esperaba un 405 donde la aplicación, por su diseño de «denegar por defecto», responde 302 al login: el código era correcto y la prueba no. Lo corregimos.
- **Rehacer a tiempo vale más que parchar.** Descartamos una primera aplicación (*NUK Expedientes*) cuando vimos que no encajaba con lo modelado, y cerramos su PR.
- **No inventar resultados.** Sonar dio cero hallazgos. En lugar de forzarlos, documentamos honestamente qué venía del diseño y qué de nuestra revisión.
- **Un error propio: pegamos secretos en una conversación con IA** (una URL de base de datos y una clave). No llegaron al repositorio, pero las rotamos de inmediato. La regla que quedó: **ningún secreto en chats, ni en capturas, ni en archivos**.
- **Los controles hay que probarlos de verdad.** El bloqueo del merge sin aprobación y la aprobación obligatoria en `production` se comprobaron en el flujo real, con capturas en `docs/evidencias/`.

## 8. Contribución de cada integrante

El historial de commits de `main` es la fuente. Esta tabla resume los aportes (**revisar y ajustar entre las tres antes de entregar**).

| Integrante | Aportes principales |
|---|---|
| **KathiaB18** | Modelo de amenazas y análisis de vulnerabilidades (checks 1 y 2). Implementación de la aplicación y sus controles (check 3: autenticación, reportes, control de acceso, validación, errores, logs), pruebas y `docs/03-controles.md`. Diseño de la interfaz (estilos, PR #22). Workflow `monitoreo.yml` (check 7, PR #27). Revisión de PR. |
| **NolmanBr** | Dueño del repositorio y de la configuración que solo él puede hacer: *ruleset* de `main`, CODEOWNERS, environment `production` con revisores, secretos, SonarQube Cloud (proyecto público, rama `main`). Pipeline CI/CD inicial, construcción de la imagen y capturas de evidencia de los checks 5 y 6. Revisión y aprobación de la mayoría de los PR y de los despliegues a producción. |
| **saya0179** | Integración del historial V1 → V2 y preparación del entorno. Endpoint `/health` y soporte de proxy. `USO_DE_IA.md`. `docs/04-sast.md` y capturas de Sonar. Despliegue en Render (servicio, base de datos, variables, siembra de usuarios) y paso de despliegue automático en el pipeline (`docs/06-nube.md`). Simulación del incidente de fuerza bruta, diagnóstico y corrección parcial del límite por IP, y `docs/07-incidente.md` (check 7). Este informe. Revisión y aprobación de PR y de despliegues. |

## 9. Enlaces de evidencia

| Check | Evidencia |
|---|---|
| 1 | [docs/01-modelo-de-amenazas.md](docs/01-modelo-de-amenazas.md) |
| 2 | [docs/02-analisis-de-vulnerabilidades.md](docs/02-analisis-de-vulnerabilidades.md) |
| 3 | [docs/03-controles.md](docs/03-controles.md), [USO_DE_IA.md](USO_DE_IA.md) |
| 4 | [docs/04-sast.md](docs/04-sast.md) |
| 5 | Ejecución en `main`, PR aprobado, paquete en GHCR, [docs/evidencias/](docs/evidencias/) |
| 6 | https://phreportes.onrender.com, [docs/06-nube.md](docs/06-nube.md) |
| 7 | Ejecución de Monitoreo en verde, [docs/07-incidente.md](docs/07-incidente.md) |
