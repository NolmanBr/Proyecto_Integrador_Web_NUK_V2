# 06 — Despliegue seguro en la nube (PH Reportes)

## 1. Resumen del despliegue

| Elemento | Valor |
|---|---|
| Aplicación | PH Reportes (Flask, roles `residente` y `admin`) |
| URL pública | https://phreportes.onrender.com |
| Plataforma | Render (plan gratuito, región Oregon) |
| Servicio web | Imagen de contenedor existente, publicada por el pipeline en GHCR: `ghcr.io/nolmanbr/proyecto_integrador_web_nuk_v2:<SHA del commit>` |
| Base de datos | PostgreSQL administrado de Render, conectada por su URL **interna** |
| Quién despliega | El job `publicar` del pipeline, **solo después de la aprobación** de otra persona en el environment `production` |
| Ejecución que desplegó | https://github.com/NolmanBr/Proyecto_Integrador_Web_NUK_V2/actions/runs/51246244029 |

### Cómo llega un cambio a la nube

1. Una rama y un pull request hacia `main`. El ruleset `proteger-main` exige 1 aprobación de otra persona y los checks `sast`, `secretos`, `dependencias` e `imagen` en verde.
2. Con el merge, el pipeline repite los controles y construye la imagen (se escanea con Trivy).
3. El job `publicar` queda **esperando** la revisión de un integrante del environment `production`. Quien lanzó la ejecución no puede aprobarla (*Prevent self-review*).
4. Al aprobarse, `publicar` sube la imagen etiquetada con el **SHA completo** del commit, genera el SBOM y llama al Deploy Hook de Render con esa imagen exacta (`imgURL`). Render despliega **esa** imagen y no otra.
5. El Deploy Hook vive en un *environment secret* (`RENDER_DEPLOY_HOOK_URL`) que solo está disponible para el job ya aprobado.

Se probó con la ejecución enlazada arriba: en Render, *Events* muestra "Triggered via Deploy Hook" y el commit `a6759d67…` en estado *Live*.

## 2. Configuración segura

| Control | Cómo se cumple |
|---|---|
| Solo HTTPS | Render sirve el sitio con TLS y redirige HTTP a HTTPS. La aplicación envía `Strict-Transport-Security` y marca la cookie de sesión como `Secure`. |
| Modo debug apagado | `FLASK_DEBUG` no está definida en Render. Además, `gunicorn.conf.py` impide arrancar con debug activo y la aplicación rechaza `DEBUG` con cookie segura. |
| Secretos fuera del código | `SECRET_KEY` y `DATABASE_URL` son variables de entorno de Render. Ninguna está en el repositorio, en la imagen ni en el pipeline. El Deploy Hook es un secreto de GitHub. |
| Detrás de proxy | `BEHIND_PROXY=true` activa ProxyFix para confiar en una sola cabecera `X-Forwarded-For` (la de Render). Así el límite de intentos cuenta la IP real. |
| Base de datos | Se usa la URL interna de Render. No hay reglas de acceso externo abiertas (Access Control vacío). |
| Contenedor sin privilegios | La imagen corre con un usuario sin privilegios (uid 10001), no como root. |
| Cabeceras de seguridad | `Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy` y `Strict-Transport-Security` en todas las respuestas. |
| Sin autenticación por defecto en rutas | Todas las rutas exigen sesión salvo el login y `/health` (deny-by-default). |
| Health check | `/health` configurado en Render para detectar un servicio caído. |
| Datos | Solo datos ficticios (cuentas `@example.com`). |

## 3. Matriz de responsabilidad compartida

Modelo: **PaaS + contenedor**. Render opera la infraestructura y el equipo opera todo lo que va dentro de la imagen y su configuración.

| Capa | Render (proveedor) | Equipo NUK | Evidencia / control |
|---|---|---|---|
| Hardware, centro de datos, red física | Seguridad física, energía, redes del proveedor | — | Fuera de nuestro alcance; confiamos en el proveedor |
| Virtualización y host | Aislamiento entre clientes, parches del host y del runtime de contenedores | — | Modelo PaaS |
| **Sistema operativo de la imagen** | — | Elegir una base mínima y mantenerla actualizada | `python:3.12-slim`; Trivy en el pipeline bloquea CRITICAL/HIGH con corrección disponible |
| **Red perimetral** | Balanceador, aislamiento de red, protección básica contra DDoS | Exponer solo el puerto necesario; no abrir la base de datos al exterior | Solo el puerto 8000 de la app; Access Control de la BD vacío |
| **TLS / HTTPS** | Certificados, renovación y terminación TLS; redirección a HTTPS | Exigir HTTPS en la app: HSTS y cookie `Secure` | `Strict-Transport-Security`, `SESSION_COOKIE_SECURE=True` |
| **Imagen del contenedor** | Ejecutarla en un entorno aislado | Qué contiene la imagen: dependencias, usuario sin privilegios, escaneo, SBOM, trazabilidad | Trivy, pip-audit, SBOM SPDX, etiqueta con SHA, GHCR |
| **Código de la aplicación** | — | Todo: validación, autorización, CSRF, XSS, SQLi, manejo de errores | Sonar (Quality Gate), pytest (138 pruebas), Bandit, revisión por PR |
| **Dependencias** | — | Mantenerlas sin vulnerabilidades conocidas | pip-audit y Dependabot |
| **Identidades y acceso a la app** | — | Autenticación, hashes de contraseña, roles, sesiones, límite de intentos | Argon2id, roles `residente`/`admin`, Flask-Limiter, cookie HttpOnly y SameSite=Lax |
| **Acceso a la plataforma** | Autenticación de la cuenta de Render | Proteger la cuenta de Render y de GitHub (2FA, mínimo privilegio) | Environment `production` con revisores; ruleset sin bypass |
| **Secretos** | Almacenarlos cifrados y entregarlos como variables de entorno | Qué secretos existen, no ponerlos en el repo, rotarlos si se exponen | Gitleaks en el pipeline; secretos de GitHub y de Render; rotación realizada |
| **Datos en la base** | Cifrado en reposo y copias del servicio administrado según el plan | Qué datos se guardan, minimizarlos, contraseñas con hash, datos ficticios | Solo datos ficticios; no se guardan datos sensibles en claro |
| **Disponibilidad** | Infraestructura y reinicio del servicio | Health check, monitoreo y respuesta | `/health`, workflow de monitoreo |
| **Registros (logs)** | Recolección y visualización de los logs del servicio | Qué se registra (eventos de seguridad sin datos sensibles) y revisarlos | Logs de seguridad en la app, visibles en Render |
| **Proceso de despliegue** | Exponer el Deploy Hook | Quién puede desplegar y con qué aprobación | PR aprobado + aprobación en `production` + hook en secreto de entorno |

Regla práctica: **si está dentro de la imagen o es una decisión de configuración, es nuestro.** Si es la infraestructura que ejecuta la imagen, es de Render.

## 4. Riesgos aceptados y limitaciones (plan gratuito)

| Limitación | Efecto | Decisión |
|---|---|---|
| El servicio gratuito se suspende por inactividad (~50 s en despertar) | Primera petición lenta; no es un fallo | Aceptado; se despierta antes de las demos |
| Sin shell ni SSH en el plan gratuito | No se puede entrar al contenedor | Se usa `docker run` con la misma imagen para tareas puntuales (sembrar usuarios) |
| La base gratuita expira a los 30 días | Los datos se pierden al vencer | Aceptado: datos ficticios y reproducibles con `sembrar` |
| Un solo worker con límite de intentos en memoria | El límite no se comparte entre instancias | Aceptado con una instancia; con varias habría que usar Redis |
| Las imágenes no se redespliegan solas | Hace falta un disparador | Lo cubre el Deploy Hook del pipeline, solo tras aprobación |
