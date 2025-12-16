import socket
import mariadb
import time
import uuid
import re
from urllib.parse import urlparse

# --- CONFIGURACIÓN ---
DB_CONFIG = {
  'user': 'root',
  'password': 'root',
  'host': '127.0.0.1',
  'port': 3306,
  'database': 'pfsense_monitoring'
}

UDP_IP = "0.0.0.0"
UDP_PORT = 5140
INTERNAL_SUBNET = "192.168.128."
ADMIN_IP = "192.168.128.1"

# --- FACTOR DE CORRECCIÓN (ESTIMACIÓN) ---
# El firewall solo loguea 1 de cada N paquetes. 
# Multiplicamos x10 para acercarnos a la realidad en logs de firewall.
# Los logs de Squid (Web) NO se multiplican porque son exactos.
FW_SAMPLING_FACTOR = 10 

active_sessions = {}
SESSION_TIMEOUT = 300

def get_db_connection():
  try:
    conn = mariadb.connect(**DB_CONFIG)
    conn.autocommit = True
    return conn
  except mariadb.Error:
    return None

def get_user_id(cursor, src_ip):
  try:
    cursor.execute("SELECT id FROM users WHERE ip_address = INET6_ATON(?)", (src_ip,))
    result = cursor.fetchone()
    if result: return result[0]
    
    new_uid = uuid.uuid4().bytes
    # Intentamos insertar ignorando errores si ya existe (race condition)
    try:
      cursor.execute("""
        INSERT INTO users (id, ip_address, user_alias, registered_at) 
        VALUES (?, INET6_ATON(?), 'Dispositivo Nuevo', NOW())
      """, (new_uid, src_ip))
    except: pass
    
    return new_uid
  except mariadb.Error:
    return None

def update_activity(cursor, user_uuid, src_ip, bytes_val, is_exact=False):
  current_time = time.time()
  
  # Si es firewall (incompleto), aplicamos factor. Si es web (exacto), no.
  final_bytes = int(bytes_val) if is_exact else int(bytes_val) * FW_SAMPLING_FACTOR
  
  session = active_sessions.get(src_ip)

  if session and (current_time - session['last_seen'] < SESSION_TIMEOUT):
    session['bytes'] += final_bytes
    session['last_seen'] = current_time
    try:
      cursor.execute("UPDATE activity_log SET end_time=NOW(), total_bytes=? WHERE id=?", (session['bytes'], session['db_id']))
    except: pass
  else:
    new_id = uuid.uuid4().bytes
    # Print para que veas en consola cuando detecta el consumo gordo
    print(f"✅ [ACTIVIDAD] {src_ip} consumió {final_bytes/1024:.2f} KB")
    try:
      cursor.execute("""
        INSERT INTO activity_log (id, user_id, start_time, end_time, total_bytes) 
        VALUES (?, ?, NOW(), NOW(), ?)
      """, (new_id, user_uuid, final_bytes))
      active_sessions[src_ip] = {'db_id': new_id, 'last_seen': current_time, 'bytes': final_bytes}
    except: pass

def process_log(data, conn):
  line = data.decode('utf-8', errors='ignore')
  cursor = conn.cursor()

  # --- CASO 1: FIREWALL (Muestreo) ---
  if "filterlog" in line:
    parts = line.split(',')
    try:
      if "IPv6" in line or "ICMPv6" in line: return

      src_ip, dst_ip, packet_len, dst_port, protocol_name = None, None, 0, 0, "TCP/UDP"

      for i, part in enumerate(parts):
        if part.startswith(INTERNAL_SUBNET):
          src_ip = part
          if i > 0: packet_len = parts[i-1] # Longitud suele estar antes de la IP
          if i + 1 < len(parts): dst_ip = parts[i+1]
          if i + 3 < len(parts) and parts[i+3].isdigit(): dst_port = int(parts[i+3])
          if i - 2 >= 0: protocol_name = parts[i-2].upper()
          break
      
      if not src_ip or src_ip == ADMIN_IP: return
      user_uuid = get_user_id(cursor, src_ip)
      if not user_uuid: return

      if "pass" in parts:
        # false = aplicar multiplicador x10
        update_activity(cursor, user_uuid, src_ip, packet_len, is_exact=False)
      
      elif "block" in parts:
        print(f"🛡️ [FW BLOQUEO] {src_ip} -> {dst_port}")
        cursor.execute("""
          INSERT INTO block_events (id, user_id, ip_blocked, reason, event_time, protocol, dst_port)
          VALUES (?, ?, INET6_ATON(?), 'Firewall Rule', NOW(), ?, ?)
        """, (uuid.uuid4().bytes, user_uuid, dst_ip, protocol_name, dst_port))

    except Exception: pass

  # --- CASO 2: SQUID PROXY (Exacto) ---
  elif "squid" in line.lower():
    try:
      ip_match = re.search(r"192\.168\.128\.\d{1,3}", line)
      if not ip_match: return
      src_ip = ip_match.group(0)
      if src_ip == ADMIN_IP: return
      user_uuid = get_user_id(cursor, src_ip)

      # URL
      url_match = re.search(r"(http[s]?://[^\s]+|CONNECT [^\s]+)", line)
      url = url_match.group(0) if url_match else "unknown"

      # Dominio
      parsed_domain = "unknown"
      try:
        tmp_url = url if url.startswith('http') else 'http://' + url
        parsed_domain = urlparse(tmp_url).netloc
      except: pass

      # DETECCIÓN INTELIGENTE DE BYTES (Mejorada V7)
      # Busca: Un numero, espacio, y luego el método (GET/POST/CONNECT)
      # Ejemplo log: ... TCP_MISS/200 104857600 GET ...
      bytes_match = re.search(r"\s(\d+)\s+(?:GET|POST|CONNECT)", line)
      bytes_web = int(bytes_match.group(1)) if bytes_match else 0

      if "DENIED" in line or "/403" in line:
        print(f"🚫 [WEB BLOQUEO] {parsed_domain}")
        cursor.execute("""
          INSERT INTO page_blocks (id, user_id, url, domain, category, event_time, http_method, response_code)
          VALUES (?, ?, ?, ?, 'Sitio Prohibido', NOW(), 'GET', 403)
        """, (uuid.uuid4().bytes, user_uuid, url, parsed_domain))
      
      # Si hay bytes > 0, es tráfico permitido (aunque sea un 200, 206, 304, etc)
      elif bytes_web > 0:
        print(f"🌍 [WEB TRAFICO] {src_ip} descargó {bytes_web/1024/1024:.2f} MB")
        # true = NO multiplicar, el dato es exacto
        update_activity(cursor, user_uuid, src_ip, bytes_web, is_exact=True)

    except Exception as e: pass

def start_server():
  sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
  sock.bind((UDP_IP, UDP_PORT))
  print(f"📡 BRIDGE pfSense: Escuchando {INTERNAL_SUBNET}x")
  conn = get_db_connection()
  while True:
    try:
      data, addr = sock.recvfrom(8192)
      try: conn.ping()
      except: conn = get_db_connection()
      if conn: process_log(data, conn)
    except KeyboardInterrupt: break
    except Exception: pass

if __name__ == "__main__":
  start_server()
