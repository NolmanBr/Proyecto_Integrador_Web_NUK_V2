# Tarea: CHECK 3 — Sesión E: documentación del check (docs/03-controles.md y USO_DE_IA.md)

## Contexto
Lee CLAUDE.md, docs/enunciado.pdf (sección "CHECK 3" y "C. Uso de agentes de IA"),
docs/01-modelo-de-amenazas.md (sección 5), docs/02-analisis-de-vulnerabilidades.md,
el código de app/ y tests/, y los prompts en docs/prompts/.
Las sesiones A, B, C y D ya están en main. Esta sesión NO cambia código: solo documenta.

Crea la rama docs/check-3 desde main actualizado.

## Entregable 1: docs/03-controles.md
### Enlaces permanentes
Usa SIEMPRE el SHA completo del commit actual de main (`git rev-parse origin/main`) con el
formato:
https://github.com/NolmanBr/Proyecto_Integrador_Web_NUK_V2/blob/<SHA>/<ruta>#L<inicio>-L<fin>
Nunca enlaces a "main" (se mueven). Comprueba que las líneas indicadas sean exactamente
las que implementan el control.

### Contenido
0. Resumen: qué controles tiene la app y cómo se verifican (pruebas automatizadas).
1. Tabla principal, con una fila por control:
   Control | Requisito del enunciado | T-xx / H-xx | Enlace al código | Prueba que lo verifica (enlace)
   Como mínimo:
   - Hash Argon2id de contraseñas.
   - Cookie de sesión HttpOnly, Secure, SameSite y duración.
   - Protección contra fijación de sesión.
   - Logout real (POST + limpieza de sesión).
   - Límite de 5 intentos por minuto en el login.
   - Bloqueo de cuenta tras 10 fallos.
   - Mensaje genérico de login y tiempo constante (CWE-204).
   - Control de acceso por rol (decorador y before_request del admin).
   - Control de acceso por objeto (obtener_reporte_propio, 404).
   - Autor tomado de la sesión, no del formulario.
   - Transiciones de estado válidas.
   - CSRF global.
   - Validación de entradas (lista blanca, longitudes, <int:id>).
   - ORM / consultas parametrizadas.
   - Escape de XSS (sin |safe).
   - Límites de abuso (reportes por hora, MAX_CONTENT_LENGTH).
   - Errores genéricos sin detalles internos.
   - Fallo cerrado.
   - Secretos solo en variables de entorno; la app no arranca sin SECRET_KEY.
   - Registro de eventos de seguridad sin datos sensibles.
2. Cómo verificar: comando para correr las pruebas y total de pruebas en verde.
3. Demostración de IDOR para la defensa: pasos exactos.
4. Pendientes de otros checks (pipeline, nube, monitoreo) con su T-xx.

## Entregable 2: USO_DE_IA.md (en la RAÍZ del repo)
Según la sección C del enunciado:
1. Herramientas usadas: Claude Code (extensión de VS Code, modelo indicado en la interfaz)
   y, si los hubo, otros agentes. Deja un espacio para que el equipo complete lo que usó cada
   integrante.
2. Para qué tareas se usó: modelado de amenazas, análisis de vulnerabilidades, generación de
   código por sesiones, pruebas y documentación.
3. Dos o tres prompts representativos: enlaza a docs/prompts/ (check1, check2 y uno del
   check 3) y resume cada uno en 2 líneas.
4. Qué se tuvo que corregir de lo que generó el agente: usa la evidencia real de este repo
   (historial de commits, notas de las sesiones, cambios pedidos en la revisión).
   Ejemplos reales de este proyecto que puedes incluir: ajuste de CWE (285→862, 798→321,
   829→1357), POR VERIFICAR resueltos con documentación de Render, filas de STRIDE agregadas
   (T-27 a T-29), tablas rotas por |safe, archivos docs/img y docs/evidencias creados como
   archivos vacíos en vez de carpetas. Agrega los de las sesiones del check 3.
   Deja una sección "Correcciones del equipo" para que agreguemos las nuestras.
5. Cómo se aplicaron las reglas de la sección C: revisión de cada línea, nada sensible en
   el chat, verificación de dependencias en PyPI (enlaza la tabla), el código de IA pasa por
   el mismo SAST y pipeline, y esta declaración.

## Reglas
- Español, Markdown limpio, tablas legibles en GitHub.
- No inventes correcciones: si no hay evidencia de algo, deja el espacio para que el equipo
  lo complete.
- No modifiques código ni otros documentos.
- No hagas commit ni push hasta que yo revise.

## Verificación final
- [ ] Todos los enlaces usan el SHA y apuntan a líneas reales (abre 3 al azar y dime cuáles).
- [ ] Cada control de la tabla tiene enlace al código y a su prueba.
- [ ] Los 6 requisitos del enunciado aparecen cubiertos.
- [ ] USO_DE_IA.md tiene las 5 partes que pide la sección C.
- [ ] Ningún secreto ni dato real.
