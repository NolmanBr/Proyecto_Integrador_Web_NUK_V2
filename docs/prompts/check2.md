# Tarea: CHECK 2 — Análisis de vulnerabilidades (Proyecto integrador, Aplicaciones Seguras, UTP)

## Contexto
Lee primero CLAUDE.md, docs/enunciado.pdf (sección "CHECK 2") y docs/01-modelo-de-amenazas.md.
El check 1 ya está aprobado en main: úsalo como base. NO escribas código de la aplicación.
Objetivo del check: anticipar cómo se podría atacar "PH Reportes" y cuánto importa cada riesgo.
Como la app aún no existe, los hallazgos son riesgos concretos del diseño, descritos como
escenarios de ataque realistas contra NUESTRA app (rutas, roles y datos reales del diseño).

## Entregable
Crea la rama docs/check-2 desde main y el archivo docs/02-analisis-de-vulnerabilidades.md,
en español, con EXACTAMENTE estas secciones:

### 0. Resumen
3 a 5 líneas: alcance, versión de OWASP y CVSS usadas, número de hallazgos
y los 3 más prioritarios.

### 1. Metodología
- Referencia: OWASP Top 10:2025 (versión vigente).
- CWE: catálogo MITRE. Usa SOLO IDs reales y escribe su nombre oficial en inglés.
- CVSS v3.1: vector completo (CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_) y puntaje base.
- Alcance: app Flask, base de datos PostgreSQL en Render, pipeline de GitHub Actions,
  imagen en GHCR. Fuera de alcance: la infraestructura propia de Render y de GitHub.
- Fuente de los escenarios: matriz STRIDE del check 1 (IDs T-xx).

### 2. Revisión contra el OWASP Top 10:2025
Una subsección POR CADA categoría, en este orden:
A01 Broken Access Control, A02 Security Misconfiguration, A03 Software Supply Chain Failures,
A04 Cryptographic Failures, A05 Injection, A06 Insecure Design, A07 Authentication Failures,
A08 Software or Data Integrity Failures, A09 Security Logging and Alerting Failures,
A10 Mishandling of Exceptional Conditions.
Cada una con:
- ¿Aplica a PH Reportes? Sí, No o Parcial, con justificación.
- Cómo podría explotarse en NUESTRA app (escenario concreto: ruta, rol, dato).
- Control que lo previene (específico y verificable) y en qué check se implementa.
- Amenazas STRIDE relacionadas (T-xx) y hallazgos relacionados (H-xx).
Si una categoría no aplica (por ejemplo, SSRF dentro de A01), explica por qué; no la omitas.
Al final, una tabla resumen: categoría | aplica | hallazgos | control principal | check.

### 3. Hallazgos con CWE y CVSS
MÍNIMO 5 hallazgos; apunta a 7 u 8 para tener margen. Tabla con columnas:
ID (H-01…) | Hallazgo | OWASP 2025 | CWE (ID + nombre) | Vector CVSS 3.1 | Puntaje | Severidad | T-xx

Después de la tabla, una ficha por hallazgo con:
- Escenario de explotación paso a paso, contra nuestra app.
- Justificación de CADA métrica del vector (por qué AV:N, por qué PR:L, etc.).
- Impacto sobre los activos del check 1 (A-xx).
- Mitigación concreta y check donde se implementa.

Deben incluirse como mínimo, si aplican al diseño:
- IDOR en /reportes/<id> (CWE-639).
- Fuerza bruta en el login (CWE-307).
- CSRF al cambiar estado o crear usuario (CWE-352).
- Escalada de residente a rutas /admin (CWE-285 o CWE-862).
- XSS almacenado en la descripción o los comentarios (CWE-79).
- Secreto expuesto en el repo o la imagen (CWE-798 o CWE-540).
- Mensajes de error con detalles internos o que revelan si un usuario existe (CWE-209 / CWE-204).
- Registro insuficiente de eventos de seguridad (CWE-778).
- Dependencia vulnerable o inventada (slopsquatting) en la cadena de suministro.
Si propones otro CWE distinto a los sugeridos, explica por qué encaja mejor.

### 4. Priorización
- Tabla ordenada: prioridad (1 = primero) | H-xx | puntaje CVSS | criterio | check.
- Criterio explícito, no solo el CVSS: exposición (sin autenticación o autenticado),
  facilidad de explotación, sensibilidad de los datos de residentes, si un control
  bloquea varios hallazgos a la vez, y costo de implementación.
- Explica en 1 o 2 párrafos qué se corrige primero y por qué.
- El orden resultante debe coincidir con el orden de trabajo del check 3.

### 5. Trazabilidad con el check 1
Tabla: H-xx | T-xx | A-xx | tarea del check 3 (de la sección 5 del documento del check 1).
Si algún hallazgo revela una amenaza que faltaba en la matriz STRIDE, indícalo
y propón la fila nueva (sin editar todavía docs/01-modelo-de-amenazas.md).

### 6. Referencias
OWASP Top 10:2025 (owasp.org/Top10/2025), MITRE CWE (cwe.mitre.org),
especificación y calculadora CVSS v3.1 de FIRST (first.org/cvss).

## Reglas
- Español, Markdown limpio, tablas legibles en GitHub (cuidado con el carácter | dentro de celdas).
- No inventes CWE ni puntajes. Calcula cada puntaje con la fórmula oficial de CVSS v3.1
  y muéstrame los cálculos. Marca POR VERIFICAR cualquier valor del que no estés seguro.
- Solo datos ficticios; no escribas secretos ni valores reales.
- Solo crea o modifica docs/02-analisis-de-vulnerabilidades.md.
- No hagas commit ni push hasta que yo revise.

## Verificación final (hazla tú antes de entregarme)
Muéstrame esta lista marcada, con evidencia de cada punto:
- [ ] Las 10 categorías del OWASP Top 10:2025 revisadas, en orden, con aplica, explotación y control.
- [ ] Al menos 5 hallazgos (indica el total).
- [ ] Cada hallazgo tiene CWE real con nombre, vector CVSS 3.1 completo y puntaje.
- [ ] Recalculaste cada puntaje desde su vector y coincide (muestra la lista vector → puntaje).
- [ ] Cada métrica de cada vector está justificada.
- [ ] La priorización tiene criterio explícito y orden de corrección.
- [ ] Trazabilidad H-xx ↔ T-xx ↔ A-xx completa.
- [ ] Ningún secreto ni dato real en el archivo.
Luego dime qué partes debo revisar con más cuidado y por qué.