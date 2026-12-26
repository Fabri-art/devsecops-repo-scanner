# devsecops-repo-scanner

CLI en Python (empaquetado en Docker) que ejecuta análisis estático de código (SAST), auditoría de dependencias (SCA) y revisión de Infraestructura como Código (IaC) sobre cualquier repositorio local, normalizando los hallazgos en un único esquema tipado y generando reportes en **Markdown** o **JSON** ordenados por severidad.

## Problema que resuelve y stack elegido

Cada motor de seguridad usa un formato JSON, nombres de campos y escalas de severidad distintos (`issue_severity` en Bandit, `extra.severity` en Semgrep, `Severity` en Trivy). Este proyecto unifica su salida en un contrato común (`Finding`) con códigos de salida pensados para CI/CD (`0` sin hallazgos bloqueantes, `1` si hay hallazgos `HIGH` o `CRITICAL`, y `2` en modo *fail-closed* si falla algún escáner o la ruta objetivo no existe).

**Por qué Bandit + Semgrep + Trivy:**
- **Bandit (SAST Python):** analiza el árbol de sintaxis (AST) de código Python sin configuración previa ni servicios externos.
- **Semgrep (SAST multi-lenguaje):** corre en segundos desde CLI sin levantar un servidor pesado ni base de datos como SonarQube.
- **Trivy (SCA + IaC):** audita dependencias vulnerables (`requirements.txt`, `package.json`, lockfiles) y misconfiguraciones en Dockerfile/Terraform sin límites de capa gratuita como Snyk.

## Arquitectura y flujo

```mermaid
flowchart LR
    A["Repo montado (/scan:ro)"] --> B["Runners (Bandit · Semgrep · Trivy)"]
    B --> C["Finding normalizado (Severity + dataclass)"]
    C --> D["Reporte Markdown / JSON (stdout o --output)"]
```

- **Núcleo sin dependencias externas:** `src/models.py`, los tres runners (`src/runners/`), `src/report.py`, `src/cli.py` y las 50 pruebas en `tests/` usan únicamente la librería estándar de Python 3.12.
- **Contenedor endurecido:** imagen multi-stage basada en `python:3.12-slim` + binario oficial copiado desde `aquasec/trivy:0.77.0` (sin `curl | sh`), dependencias Python fijadas (`bandit==1.9.4`, `semgrep==1.190.0`), `/app` de solo lectura y ejecución con usuario no-root (`scanner`).

## Uso rápido

Construir la imagen:

```powershell
docker build -t devsecops-repo-scanner .
```

Ejecutar el escaneo en una línea (montando el repositorio actual en solo lectura):

```powershell
docker run --rm -v "${PWD}:/scan:ro" devsecops-repo-scanner /scan
```

Opciones útiles del CLI:

```powershell
# Seleccionar herramientas específicas y salida en JSON
docker run --rm -v "${PWD}:/scan:ro" devsecops-repo-scanner /scan --tools bandit,trivy --format json
```

Flags disponibles: `--format {markdown,json}` (por defecto `markdown`), `-o/--output <ruta>`, `--tools <lista>` (por defecto `bandit,semgrep,trivy`), `--semgrep-config <ruleset>` (por defecto `p/default`) y `--allow-tool-failures` (continúa con código de salida *best-effort* si falla alguna herramienta; sigue devolviendo `2` si fallan todas).

## Evidencia: auto-escaneo real del repositorio

Resultado real ejecutando `docker run --rm -v "${PWD}:/scan:ro" devsecops-repo-scanner /scan --tools bandit,trivy`:

| Severity | Count |
| --- | ---: |
| CRITICAL | 0 |
| HIGH | 0 |
| MEDIUM | 0 |
| LOW | 10 |
| INFO | 0 |

- **Código de salida:** `0` (sin hallazgos `HIGH` ni `CRITICAL`).
- **Detalle:** 9 avisos `LOW` de Bandit (`B404`/`B603` por el uso controlado de `subprocess.run` sin `shell=True` en los runners y tests) y 1 aviso `LOW` de Trivy (`DS-0026`: ausencia de `HEALTHCHECK` en `Dockerfile`, esperado en un contenedor CLI efímero; la regla de usuario no-root `DS-0002` pasó sin hallazgos).

## Pruebas unitarias locales

```powershell
python -m unittest discover -s tests -v
```
