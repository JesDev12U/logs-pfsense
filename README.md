# Centralización y Reportes de Logs de pfSense

Proyecto para centralizar logs generados por un firewall pfSense (firewall + proxy Squid), almacenarlos en una base de datos MariaDB/MySQL y generar reportes gráficos diarios. Está pensado como una herramienta docente/práctica para monitorizar consumo, bloqueos y actividad web en una red local.

## Resumen rápido

- Los logs llegan desde pfSense (filterlog / Squid) a través de UDP al _bridge_ (`src/bridge_pfsense.py`).
- El bridge procesa los mensajes y los inserta en una base de datos MariaDB/MySQL (configurable en `DB_CONFIG`).
- Los reportes se generan con `src/generador_reportes.py` y producen imágenes PNG en `Reportes_Red/YYYY-MM-DD/`.

## Estructura del repositorio

- `src/` - Scripts principales:
  - `bridge_pfsense.py` — recibe logs por UDP y los inserta en la base de datos.
  - `generador_reportes.py` — consulta la base y genera gráficas (pandas + matplotlib).
  - `debug_pfsense.py` — utilidades y herramientas de depuración (revisión rápida).
  - `simulador_trafico.py` — genera logs de prueba para simular tráfico.
  - `reset_database.py` — (util) resetea o inicializa la base según `db/new_db.sql`.
- `db/` - scripts SQL:
  - `new_db.sql` — esquema/seed para crear la base `pfsense_monitoring`.
  - `test_sql.sql` — consultas de prueba.
- `Reportes_Red/` — carpeta donde `generador_reportes.py` guarda las imágenes por fecha.

## Requisitos

- Sistema: macOS / Linux / Windows (Python).
- Python 3.8+.
- MariaDB / MySQL accesible desde los scripts (host/credenciales en `DB_CONFIG`).
- Paquetes Python (sugeridos):
  - mariadb
  - pandas
  - matplotlib
  - numpy

Puedes instalar las dependencias mínimas con pip (dentro de un virtualenv recomendado):

```zsh
python3 -m venv .venv
source .venv/bin/activate
pip install mariadb pandas matplotlib numpy
```

## Configuración de la base de datos

1. Ajusta la conexión en los scripts editando `DB_CONFIG` dentro de `src/bridge_pfsense.py` y `src/generador_reportes.py` (usuario, contraseña, host, puerto, database).
2. Crea la base y tablas usando el SQL incluido:

```zsh
# Desde un cliente mysql/mariadb
mysql -u root -p < db/new_db.sql
```

Nota: los scripts esperan una base llamada por defecto `pfsense_monitoring` en los ejemplos; cambia el nombre o la configuración si es necesario.

## Uso rápido

1. Arrancar el bridge (recibe logs de pfSense por UDP en el puerto 5140):

```zsh
source .venv/bin/activate
python3 src/bridge_pfsense.py
```

El bridge escucha en `UDP_PORT = 5140` por defecto y tiene parámetros editables (subred interna, puerto, DB). pfSense debe enviar logs hacia la IP/puerto de la máquina donde corre el bridge.

2. Generar reportes (consulta la base y crea PNGs):

```zsh
python3 src/generador_reportes.py
```

Salida: `Reportes_Red/YYYY-MM-DD/` con imágenes como `1_Consumo_Datos.png`, `2_Tiempo_Actividad.png`, etc.

3. Simular tráfico (opcional, para pruebas locales):

```zsh
python3 src/simulador_trafico.py
```

## Contrato (inputs / outputs / efectos)

- Inputs: paquetes de log UDP desde pfSense con líneas de `filterlog` (firewall) y registros de Squid.
- Efecto: inserción/actualización en tablas SQL (`users`, `activity_log`, `block_events`, `page_blocks`, etc.).
- Outputs: imágenes PNG de reportes guardadas en `Reportes_Red/<fecha>/`.

## Puntos importantes y casos límite

- Asegúrate de que la base de datos esté accesible y que las credenciales en `DB_CONFIG` sean correctas.
- El bridge intenta reconectar si la conexión DB falla, pero conviene ejecutar el servicio con supervisión (systemd, launchd, pm2, docker, etc.).
- Los logs del firewall se corrigen mediante un factor de muestreo (FW_SAMPLING_FACTOR) porque pfSense puede no registrar todos los paquetes —ese multiplicador se define en `bridge_pfsense.py`.
- `generador_reportes.py` asume columnas/tipos específicos en la DB (consultas en código); si modificas el esquema ajusta las consultas.
- Si no hay datos para una sección, el script omite esa gráfica y emite un aviso.

## Desarrollo y pruebas

- Para pruebas rápidas:

  1.  Crea la DB con `db/new_db.sql`.
  2.  Levanta el bridge en una terminal.
  3.  En otra terminal, ejecuta `simulador_trafico.py` para enviar logs de ejemplo.
  4.  Ejecuta `generador_reportes.py` y revisa `Reportes_Red/`.

- Añadir tests unitarios: sugerido crear pruebas que validen:
  - parsing de líneas de log (unidad para `process_log`).
  - inserciones en una DB SQLite temporal o mock de `mariadb`.
