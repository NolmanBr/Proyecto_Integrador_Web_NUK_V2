# 07 — Incidente simulado: fuerza bruta contra el inicio de sesión

## 1. Resumen

El 23 de diciembre de 2026 el equipo simuló un ataque de fuerza bruta contra el inicio de
sesión de **PH Reportes**, en su propia URL pública (https://phreportes.onrender.com), con un
script que prueba contraseñas de diccionario contra una cuenta de prueba ficticia
(`residente2@example.com`). Ningún dato real se vio involucrado.

El control que **detiene** la fuerza bruta (bloqueo de la cuenta tras 10 fallos) funcionó
correctamente, antes y después de cualquier cambio. El control que debía **frenar la
velocidad** del ataque (límite de 5 intentos por minuto por IP) no se activó, ni antes ni
después de dos intentos de corrección. Investigamos la causa, la reprodujimos en local,
corregimos lo que pudimos corregir con confianza, y documentamos honestamente lo que no se
pudo resolver sin introducir un riesgo peor. Esa es la historia que recoge este documento.

## 2. Cómo se hizo la simulación

- **Objetivo:** únicamente `https://phreportes.onrender.com` (aplicación propia del equipo).
- **Cuenta de prueba:** `residente2@example.com` (cuenta ficticia, sin datos reales).
- **Método:** script propio (`simular_fuerza_bruta.py`) que envía contraseñas de una lista de
  diccionario, respetando las cookies de sesión y el token CSRF del formulario.
- **Quién lo ejecutó:** saya0179, desde su equipo.

## 3. Primer hallazgo: el límite por IP no se activó

**Línea de tiempo (horas en UTC, de los logs de Render):**

| Hora (UTC) | Evento | Detalle |
|---|---|---|
| 05:49:39 – 05:49:57 | 10 intentos de inicio de sesión seguidos | `evento=login_fallido`, `motivo='contrasena_incorrecta'` |
| — | — | `ip=` observadas en la ráfaga: `10.194.73.223`, `10.197.76.28`, `10.194.98.155` (varía entre peticiones consecutivas del mismo cliente) |
| 05:51:04 | 11.º intento | `evento=login_fallido`, **`motivo='cuenta_bloqueada'`** |
| 05:51:06 – 05:51:12 | 4 intentos más | Mismo resultado: `motivo='cuenta_bloqueada'` |

![Logs de Render: la IP cambia entre peticiones y, en el intento 11, el bloqueo por cuenta se activa](evidencias/incidente-logs-ip-y-bloqueo.png)

**Lo que no apareció en ningún momento:** ninguna respuesta `HTTP 429` ni ningún
`evento=limite_excedido`, pese a que se hicieron 10 intentos en menos de 20 segundos
(el límite configurado es de 5 por minuto por IP).

### Qué sí funcionó: el bloqueo por cuenta

El contador de fallos por cuenta (`MAX_FALLOS = 10`, en `app/auth.py`) no depende de la IP, y
actuó exactamente como estaba diseñado: en el intento número 11, el `motivo` cambió de
`contrasena_incorrecta` a `cuenta_bloqueada`. La cuenta quedó bloqueada 15 minutos (T-01/T-23/
H-03). Esta es la evidencia de que, aunque el límite por IP falló, **el ataque sí fue
contenido**.

## 4. Diagnóstico de la causa

La columna `ip=` del log muestra que la dirección que la aplicación atribuye al mismo cliente
(la misma computadora, ejecutando el mismo script sin interrupción) cambia entre peticiones
consecutivas.

La aplicación usaba `ProxyFix(app.wsgi_app, x_for=1, x_proto=1)` para obtener la IP real del
cliente detrás del proxy de Render. Reproducido en local con la propia librería de Werkzeug,
se confirmó que `x_for=1` toma el valor **más a la derecha** de la cabecera
`X-Forwarded-For`, que corresponde al salto más cercano a la aplicación, no al cliente.

## 5. Primer intento de corrección: x_for=2

Se cambió `x_for` de 1 a 2, con la hipótesis de que Render añadía un salto adicional de forma
constante. Las 138 pruebas automatizadas (actualizadas para simular dos saltos) siguieron en
verde, y el cambio se desplegó (PR `fix/proxy-ip-real`, ejecución #61 del pipeline).

**Resultado tras el despliegue:** se repitió la ráfaga y la `ip=` **siguió cambiando** entre
peticiones (`10.194.73.223`, `10.194.98.155`, `10.197.76.28`...), y siguió sin aparecer ningún
`429` ni `limite_excedido`. El cambio de `x_for=1` a `x_for=2` no corrigió el problema.

![Logs de Render tras desplegar x_for=2: la IP sigue cambiando entre peticiones](evidencias/incidente-correccion-sigue-fallando.png)

## 6. Por qué se decidió no seguir adivinando el número de saltos

Antes de intentar un tercer valor, se investigó cómo maneja Render la cabecera
`X-Forwarded-For`. En los foros propios de la comunidad de Render, otros desarrolladores
confirman que Render **no limpia ni reinicia** la cabecera que llega del cliente, solo le
añade la IP de su propio proxy, y que su infraestructura reparte las peticiones entre varios
nodos internos que no son estables entre una petición y la siguiente. En otras palabras: no
existe un número fijo de "saltos" que se pueda configurar una sola vez y que funcione siempre,
porque la propia infraestructura interna de Render varía.

Se consideró una alternativa — confiar directamente en el valor más a la izquierda de la
cabecera, sin pasar por `ProxyFix` — pero se descartó: como Render **no reescribe** lo que el
cliente envía, cualquier atacante podría poner su propia cabecera `X-Forwarded-For` con un
valor falso y distinto en cada petición, y el límite por IP quedaría completamente burlado
(peor que el problema original). El propio comentario del código, desde antes del incidente,
ya advertía este riesgo.

**Decisión:** no seguir ajustando `x_for` a ciegas. Se documenta el límite por IP como una
limitación conocida de esta plataforma gratuita, y se deja como defensa real, ya demostrada,
el bloqueo por cuenta (sección 3), que no depende de identificar la IP del cliente.

## 7. Qué se mejoraría a futuro

- Preguntar directamente a soporte de Render, o usar un plan con una topología de red
  documentada, en vez de inferir el número de saltos por prueba y error.
- Agregar un límite **global** al endpoint de login (por ejemplo, 20 intentos por minuto entre
  todos los clientes, sin distinguir por IP), como defensa adicional que no depende de resolver
  la IP real.
- Si la aplicación llegara a correr con más de un worker o más de una instancia, el límite en
  memoria (`memory://`) dejaría de ser válido (T-28); habría que usar un almacenamiento
  compartido como Redis, junto con la solución de la IP real.
- Agregar una alerta en el monitoreo (`monitoreo.yml`) que avise si el bloqueo por cuenta se
  activa con frecuencia inusual, como señal temprana de un ataque en curso.

## 8. Evidencia

- Script de simulación: `simular_fuerza_bruta.py` (en el repositorio del equipo, fuera de la
  aplicación).
- Logs de Render con los eventos citados arriba: `docs/evidencias/incidente-logs-ip-y-bloqueo.png` y
  `docs/evidencias/incidente-correccion-sigue-fallando.png`.
- PR del primer intento de corrección: https://github.com/NolmanBr/Proyecto_Integrador_Web_NUK_V2/pull/29
- Ejecución del pipeline que lo desplegó: https://github.com/NolmanBr/Proyecto_Integrador_Web_NUK_V2/actions/runs/51262167358
