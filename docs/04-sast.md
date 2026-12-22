# Check 4 — Análisis estático (SAST)

Proyecto en SonarQube Cloud: <https://sonarcloud.io/project/overview?id=nolmanbr_Proyecto_Integrador_Web_NUK_V2>
Repositorio: <https://github.com/NolmanBr/Proyecto_Integrador_Web_NUK_V2>

**Resumen.** El análisis estático de la rama `main` termina con el Quality Gate en verde, **0 issues** y **0 Security Hotspots**. Un segundo analizador (Bandit) tampoco encuentra nada. No es casualidad ni un análisis sin alcance: PH Reportes se escribió con la seguridad pedida desde el diseño (modelo de amenazas del check 1, análisis del check 2 y controles del check 3), de modo que los defectos que un SAST suele marcar se previnieron antes de la primera ejecución. Este documento explica cómo está configurado el análisis, qué resultado da, por qué da cero y qué correcciones encontró la revisión estática del propio equipo.

---

## 1. Cómo está configurado

| Elemento | Dónde | Qué hace |
|---|---|---|
| Proyecto de SonarQube Cloud | `sonar-project.properties` (`sonar.projectKey=nolmanbr_Proyecto_Integrador_Web_NUK_V2`, `sonar.sources=app`, `sonar.tests=tests`) | Analiza el código de la aplicación y las pruebas |
| Job `sast` | `.github/workflows/pipeline.yml` | Corre `pytest --cov=app` (genera `coverage.xml`) y después el escáner de Sonar |
| Quality Gate que bloquea | `-Dsonar.qualitygate.wait=true` en el paso del escáner | Si el Quality Gate falla, el job falla |
| Check obligatorio | Ruleset de `main` | El PR no se puede fusionar si `sast` no pasa (en los PR aparece con la etiqueta *Required*) |
| Token | Secreto de GitHub `SONAR_TOKEN` | No hay ningún token en el repositorio |
| Action fijada por SHA | `SonarSource/sonarqube-scan-action@fd88b7d…` | Evita que una etiqueta móvil cambie el código que corre en el pipeline |

**Sin excepciones.** El job `sast` no usa `continue-on-error`, no hay `-Dsonar.qualitygate.wait=false` ni se desactiva ninguna regla con `#NOSONAR` ni `# nosec`. El código generado con ayuda de IA pasa por el mismo análisis que el resto (regla C.4 del enunciado, ver [USO_DE_IA.md](../USO_DE_IA.md)).

---

## 2. Resultado del análisis (rama `main`, 21 de diciembre de 2026)

| Métrica | Resultado |
|---|---|
| Quality Gate | **Passed** (todas las condiciones) |
| Issues abiertos (Seguridad, Fiabilidad y Mantenibilidad) | **0** |
| Security Hotspots | **0** (100 % revisados) |
| Cobertura | **97,4 %** |
| Duplicación | **0,0 %** |
| Tamaño | 1,3 mil líneas de código |

Capturas (en `docs/evidencias/`):

- ![Resumen de SonarQube Cloud: Quality Gate Passed](evidencias/sonar-resumen.png)
- ![Issues sin filtros: 0 issues](evidencias/sonar-issues.png)
- ![Security Hotspots: 100 % revisados](evidencias/sonar-hotspots.png)

Los PR también reciben el comentario automático del bot de SonarQube Cloud con el Quality Gate (por ejemplo, [PR #19](https://github.com/NolmanBr/Proyecto_Integrador_Web_NUK_V2/pull/19): 0 issues, 0 Security Hotspots).

---

## 3. Triage de los Security Hotspots

| Estado | Cantidad |
|---|---|
| Por revisar (*To review*) | 0 |
| Corregidos (*Fixed*) | 0 |
| Seguros (*Safe*) | 0 |

No hay hotspots que justificar. SonarQube Cloud indica además que el concepto de *Security Hotspot* está en desuso y que esos hallazgos ahora salen como *security issues* en la pantalla de Issues; esa pantalla también está en 0 (sección 2). Si en el futuro aparece uno, el procedimiento del equipo es: abrirlo, leer la regla, decidir si es explotable en esta aplicación y marcarlo *Fixed* (con el commit) o *Safe* (con un comentario que explique por qué no es explotable). Nunca se deja sin revisar.

---

## 4. Segunda herramienta: Bandit

Para no depender de un solo analizador se ejecutó también **Bandit**, un SAST específico de Python, sobre el código de la aplicación:

```bash
pip install bandit
bandit -r app run.py gunicorn.conf.py
```

Resultado: **1041 líneas analizadas, 0 issues** de cualquier severidad y confianza, y 0 omisiones con `# nosec`. Bandit se ejecutó de forma manual y no forma parte del pipeline.

---

## 5. Por qué el resultado es cero: la seguridad estaba en el diseño

Los defectos que un SAST suele encontrar en una aplicación Flask (inyección SQL, XSS, secretos en el código, criptografía débil, modo de depuración, deserialización insegura) estaban cubiertos por una amenaza del modelo del check 1, un hallazgo del check 2 y un control del check 3 antes de analizar nada. La tabla resume la relación; los controles con su código y su prueba están en [docs/03-controles.md](03-controles.md).

| Clase de defecto que marca un SAST | Amenaza / hallazgo | Cómo se previno en el código |
|---|---|---|
| Inyección SQL | T-07 (H-01 en el filtrado por dueño) | Solo el ORM de SQLAlchemy con parámetros ligados; la búsqueda `?q=` usa `ilike` parametrizado con comodines escapados y máximo 100 caracteres |
| XSS | H-05 / T-08 | Autoescape de Jinja2; prohibido `\|safe` y `Markup()` sobre datos de usuario; `Content-Security-Policy: default-src 'self'` |
| Credenciales y claves en el código | H-06 | `SECRET_KEY` y cadena de conexión solo desde variables de entorno; `.env` en `.gitignore`; Gitleaks en el pipeline |
| Almacenamiento débil de contraseñas | H-03 | Argon2id (`argon2-cffi`), nunca contraseñas en claro |
| Modo de depuración activo | H-08 / T-29 | `gunicorn.conf.py` impide arrancar con `FLASK_DEBUG` activo; nunca `flask run` en producción |
| Revelación de información en errores | H-08 / T-17 | Manejadores 404/500 genéricos y mensaje único de login (CWE-204) |
| CSRF | H-04 / T-09 | `CSRFProtect` global de Flask-WTF |
| Autorización ausente | H-01 / H-02 | Denegar por defecto: toda ruta exige sesión salvo una lista corta de rutas públicas |
| Dependencias con vulnerabilidades | H-09 | Versiones fijadas, `pip-audit` y Dependabot |

El efecto es verificable: 138 pruebas automatizadas (cobertura 97,4 %) ejercitan estos controles y el job `sast` las ejecuta antes de que Sonar analice.

---

## 6. Hallazgos corregidos, con el antes y el después

**Aclaración honesta.** SonarQube Cloud y Bandit no reportaron ningún hallazgo en `main`, por lo que no podemos presentar tres issues de Sonar corregidos, y no introdujimos fallos a propósito para arreglarlos. Lo que sí documentamos son **tres defectos reales que encontró la revisión estática del propio equipo** (lectura del código generado antes de fusionarlo) y que corrigimos antes del primer análisis. Quedan en el historial de git y se pueden verificar commit por commit. **No fueron detectados por Sonar.**

### Hallazgo 1 — Validación de correo insuficiente en `flask crear-usuario` (CWE-20, T-07)

- **Antes** (`app/cli.py`): el comando que crea las cuentas solo comprobaba que el correo tuviera una arroba.
  ```python
  if "@" not in correo or len(correo) > 254:
      raise click.ClickException("Correo no válido.")
  ```
- **Problema:** aceptaba valores como `@`, `a@` o `x y@z`, con un criterio distinto al del formulario web. Dos validaciones distintas para el mismo dato es una fuente de errores y de cuentas inconsistentes.
- **Después:**
  ```python
  if len(correo) > 254 or not re.fullmatch(PATRON_CORREO, correo):  # T-07: mismo formato que la web
      raise click.ClickException("Correo no válido.")
  ```
  Se reutiliza `PATRON_CORREO` de `app/formularios.py`, el mismo del formulario. La consulta de existencia usa además `db.session.scalar(db.select(...))` con parámetro ligado.
- **Commit:** [`de3fb6f`](https://github.com/NolmanBr/Proyecto_Integrador_Web_NUK_V2/commit/de3fb6f2dca6b85394fe03a83a6689f51aaaaa4d)

### Hallazgo 2 — Arranque de producción sin configuración ni protección contra el modo depuración (CWE-489, H-08 / T-29)

- **Antes** (`run.py`): el comando de producción solo existía como texto en un comentario y no había ninguna protección si alguien lo ejecutaba mal.
  ```python
  Producción: gunicorn --workers 1 --timeout 30 --bind 0.0.0.0:$PORT run:app
  ```
- **Problema:** nada impedía arrancar en producción con `flask run` o con `FLASK_DEBUG=1`, lo que expone el depurador interactivo de Werkzeug (ejecución de código remota, CWE-489), y los parámetros que sostienen otros controles (un solo *worker* por el límite de intentos en memoria, T-28, y el *timeout*) dependían de que alguien los recordara.
- **Después** (`gunicorn.conf.py`, nuevo): `workers = 1`, `timeout = 30` y un gancho `on_starting` que impide arrancar si el entorno tiene el modo depuración activo.
  ```python
  def on_starting(server):
      if os.environ.get("FLASK_DEBUG", "").strip().lower() in {"1", "true", "si", "sí", "yes", "on"}:
          raise RuntimeError("FLASK_DEBUG está activo: gunicorn no arranca en modo depuración.")
  ```
  El `run.py` pasó a indicar `gunicorn run:app`, que lee esa configuración.
- **Commits:** [`d503516`](https://github.com/NolmanBr/Proyecto_Integrador_Web_NUK_V2/commit/d503516fc183d049365349bd6dc8dfe5a2174000) y su integración en `e726357`.

### Hallazgo 3 — Controles implementados pero sin prueba automatizada (CWE-384, T-03; CWE-204, T-17 / H-07)

- **Antes:** la revisión de la sesión E encontró dos controles que estaban bien implementados pero **sin ninguna prueba**: el descarte de la sesión previa al iniciar sesión (fijación de sesión) y la verificación contra un hash ficticio cuando el correo no existe (igualar el costo de la respuesta). Sin prueba, una modificación futura podía eliminarlos y todo el conjunto seguiría en verde.
- **Después:** se agregaron `test_login_descarta_la_sesion_previa_fijacion` y `test_correo_inexistente_verifica_contra_hash_ficticio` en `tests/test_auth.py`. Para comprobar que las pruebas no pasan por casualidad, se **rompió cada control a propósito en una copia local sin commit**: sin `session.clear()` antes de `login_user()` falló la prueba de fijación, y sin la llamada con `HASH_FICTICIO` falló la del hash. Después se restauró el archivo con git.
- **Commit:** [`72f7ce2`](https://github.com/NolmanBr/Proyecto_Integrador_Web_NUK_V2/commit/72f7ce2e40c6257452509449e2a3a940dbe0d3e2) (PR #8)

---

## 7. Qué haremos si aparece un hallazgo nuevo

1. El job `sast` falla en el PR y el ruleset impide fusionarlo.
2. Se abre el issue en SonarQube Cloud, se lee la regla y se decide si es real.
3. Si es real, se corrige en el mismo PR y se documenta aquí con el antes y el después; si no lo es, se marca *Safe* o *False positive* con un comentario que lo justifique.
4. Nunca se desactiva la regla, ni se baja el Quality Gate, ni se añade `#NOSONAR` sin justificación revisada por otro integrante.
