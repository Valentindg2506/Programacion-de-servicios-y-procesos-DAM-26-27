# Code Audit Cluster

Auditor de código fuente distribuido con Python, WebSockets, SQLite y Ollama. Mantiene tres procesos —Master, Broker y Slave— y añade análisis estático local, auditoría mediante modelos de lenguaje, validación de hallazgos, recuperación de trabajos e informes Markdown/JSON.

> El proyecto analiza código como texto. No ejecuta el repositorio auditado. Los resultados automáticos son indicios y deben revisarse antes de considerarlos vulnerabilidades confirmadas.

## 1. Requisitos

- Python 3.10 o superior.
- Ollama instalado en cada máquina que ejecute un Slave.
- El mismo modelo de Ollama instalado en los Slaves que vayan a recibir esos trabajos.
- Conectividad TCP entre Master, Broker y Slaves.

El único paquete Python externo es `websockets`.

## 2. Instalación

Clona o copia esta carpeta en los equipos que vayan a participar. En el equipo que actuará como Broker:

```bash
cd code-audit-cluster
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Genera tres tokens distintos:

```bash
python -c "import secrets; print(secrets.token_urlsafe(36))"
python -c "import secrets; print(secrets.token_urlsafe(36))"
python -c "import secrets; print(secrets.token_urlsafe(36))"
```

Coloca los valores en `.env`:

```dotenv
MASTER_TOKEN=token_generado_1
SLAVE_TOKEN=token_generado_2
MONITOR_TOKEN=token_generado_3
CODEAUDIT_SERVER=ws://127.0.0.1:8765
CODEAUDIT_MODEL=gemma3:4b
OLLAMA_URL=http://127.0.0.1:11434
CODEAUDIT_OLLAMA_TIMEOUT=900
CODEAUDIT_NUM_PREDICT=1800
```

El Broker y Master deben compartir `MASTER_TOKEN`; el Broker y todos los Slaves deben compartir `SLAVE_TOKEN`. El `MONITOR_TOKEN` se configura en el equipo Broker y en el navegador que accede al panel. No reutilices los tokens del sistema anterior: los valores que aparecían en los scripts compartidos deben considerarse expuestos.

Copia las variables necesarias a los demás equipos usando un canal seguro. No subas `.env` a Git.

## 3. Arranque del Broker

En el equipo central:

```bash
source .venv/bin/activate
python server.py --host 0.0.0.0 --port 8765 --monitor-host 127.0.0.1 --monitor-port 8766
```

- WebSocket: puerto `8765`.
- Monitor: `http://127.0.0.1:8766`.
- Base de datos: `codeaudit_broker.sqlite3`.

El monitor queda limitado a localhost por defecto. Para acceder desde otro equipo, utiliza un túnel SSH o un proxy HTTPS autenticado; no expongas el puerto del monitor directamente a Internet.

En el firewall permite el puerto TCP 8765 únicamente desde las máquinas participantes. El puerto 8766 no necesita exposición externa.

## 4. Arranque de los Slaves

En cada equipo trabajador instala el proyecto y las dependencias. Comprueba que Ollama responde y que el modelo está descargado:

```bash
ollama list
ollama pull gemma3:4b
```

Arranca el trabajador (cambia la IP por la del Broker):

```bash
source .venv/bin/activate
python slave.py \
  --server ws://192.168.1.10:8765 \
  --ollama http://127.0.0.1:11434 \
  --model gemma3:4b \
  --prefetch 2 \
  --concurrency 1
```

Parámetros:

- `--prefetch`: máximo de trabajos que el Broker puede asignar al equipo (1–8).
- `--concurrency`: inferencias simultáneas locales (1–4). Empieza por `1`, especialmente con GPU de VRAM limitada.
- `--languages`: lenguajes aceptados, separados por coma; `*` acepta todos los soportados.
- `--model`: nombre exacto del modelo instalado en Ollama.
- `--timeout`: timeout HTTP de Ollama en segundos.

El Broker solo asigna un trabajo si el trabajador declara que admite su lenguaje y el modelo solicitado. El Master y todos los Slaves que participan deben usar el mismo valor de `--model`.

## 5. Ejecutar una auditoría

En el equipo que contiene el proyecto:

```bash
source .venv/bin/activate
python master.py \
  --project /ruta/al/proyecto \
  --server ws://192.168.1.10:8765 \
  --model gemma3:4b
```

Formatos de entrada: carpeta local. El escáner reconoce PHP, Python, JavaScript/TypeScript, SQL, HTML/CSS, Java, Kotlin, Go, Ruby, C#, C/C++, Rust, Swift, Dart, Scala, shell, JSON, YAML, XML, TOML, INI, Dockerfile, Markdown y Terraform.

La salida se guarda en:

```text
codeaudit-reports/<audit_id>/report.md
codeaudit-reports/<audit_id>/report.json
```

El estado local y los paquetes de trabajos se guardan en:

```text
<proyecto>/.codeaudit/state.sqlite3
```

Ese directorio se excluye del escaneo. Los payloads guardados localmente contienen el código saneado de secretos comunes; el código original no se copia al Broker.

## 6. Reanudar una auditoría

El Master guarda el estado y confirma los resultados al Broker solo después de guardarlos localmente. Si el proceso Master se interrumpe, puedes reanudarlo con el ID mostrado al iniciar:

```bash
python master.py \
  --resume ID_DE_AUDITORIA \
  --state-db /ruta/al/proyecto/.codeaudit/state.sqlite3 \
  --server ws://192.168.1.10:8765
```

Mantén disponible el Broker y los Slaves. Si se reinicia el Broker, su base `codeaudit_broker.sqlite3` conserva la cola y los resultados; si se pierde esa base, el Master reenvía los trabajos pendientes que aún tenga registrados localmente.

## 7. Qué hace el análisis

### Análisis estático local

Las reglas incluidas detectan patrones sospechosos como `eval`, `exec`, `shell=True`, `pickle`, `yaml.load`, consultas SQL dinámicas en algunos patrones PHP/Python, `innerHTML`, ejecución de comandos y posibles secretos incrustados. También registra marcadores TODO/FIXME.

Son reglas heurísticas, no un análisis semántico completo. Pueden producir falsos positivos y no garantizan detectar todas las vulnerabilidades.

### Análisis con Ollama

Cada tarea recibe un fragmento de archivo, número de líneas, lenguaje, referencias de contexto cercanas y las pistas del análisis estático. El prompt exige JSON estructurado y pide evidencia literal. El Master descarta resultados que apunten a otro archivo o a líneas fuera del fragmento.

`evidence_matched` solo significa que la cita aparece en el código analizado; no confirma por sí sola que el problema sea explotable. `needs_review` indica que la evidencia no coincide literalmente o necesita inspección.

### Informes

Cada hallazgo incluye severidad, categoría, archivo, rango de líneas, descripción, evidencia, recomendación, confianza estimada, origen y estado de verificación.

## 8. Opciones del Master

```bash
python master.py --help
```

- `--max-file-bytes`: tamaño máximo por archivo (por defecto 512 KB).
- `--max-files`: límite de archivos por proyecto (20.000).
- `--chunk-lines`: líneas máximas aproximadas por fragmento (180).
- `--max-chunk-chars`: máximo de caracteres por fragmento (12.000).
- `--context-files`: archivos hermanos adicionales como contexto (2).
- `--batch`: cantidad de trabajos por mensaje al Broker (1–20).
- `--audit-timeout`: límite total de espera en segundos (28.800).
- `--output`: carpeta de informes.
- `--state-db`: ruta de la base local de estado.

El escáner excluye `.git`, `node_modules`, `vendor`, entornos virtuales, directorios de build y archivos sensibles típicos (`.env*`, claves privadas, certificados y almacenes de claves). También respeta patrones simples de `.gitignore` y `.codeauditignore`. No sigue enlaces simbólicos.

## 9. Pruebas

Desde la carpeta raíz:

```bash
python -m unittest discover -s tests -v
python -m compileall -q .
```

Las pruebas cubren el escaneo, exclusiones, detección estática, saneamiento de secretos, validación de rutas, creación de trabajos, validación de hallazgos y deduplicación.

## 10. Seguridad y límites

- Rota los tokens anteriores y utiliza tokens diferentes para Master, Slave y monitor.
- Usa `wss://` detrás de TLS cuando el tráfico salga de una LAN controlada.
- No expongas el panel HTTP sin túnel o proxy autenticado.
- El código se transmite al Broker y al servicio Ollama que hayas configurado; despliega ambos en redes de confianza.
- Los archivos de secretos conocidos se excluyen y algunos patrones de credenciales se redactan antes de transmitir código. Ningún detector puede identificar todos los secretos: revisa los repositorios antes de auditarlos.
- El programa no ejecuta pruebas del proyecto ni comandos definidos por el repositorio.
- Los resultados de IA pueden contener falsos positivos y falsos negativos. No uses el informe como única garantía de seguridad.
- SQLite WAL es apropiado para este Broker de un solo proceso. No ejecutes varias instancias de Broker sobre la misma base.

## 11. Protocolo y persistencia

El protocolo WebSocket está versionado (`protocol_version=1`). El Broker persiste auditorías y trabajos en SQLite, asigna mediante capacidad declarada, renueva leases con heartbeat y reintenta errores hasta el máximo configurado. Los resultados completados se mantienen hasta que el Master los guarda y envía `ack`.
