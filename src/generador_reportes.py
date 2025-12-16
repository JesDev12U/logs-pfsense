import mariadb
import pandas as pd
import matplotlib.pyplot as plt
import os
from datetime import datetime
import sys
from urllib.parse import urlparse
import numpy as np
import warnings

# --- CONFIGURACIÓN ---
DB_CONFIG = {
  'user': 'root',
  'password': 'root',
  'host': '127.0.0.1',
  'port': 3306,
  'database': 'pfsense_monitoring'
}

plt.style.use('ggplot') 
warnings.filterwarnings('ignore')

def crear_estructura_carpetas():
  base_dir = "Reportes_Red"
  if not os.path.exists(base_dir): os.makedirs(base_dir)
  fecha_hoy = datetime.now().strftime("%Y-%m-%d")
  report_dir = os.path.join(base_dir, fecha_hoy)
  if not os.path.exists(report_dir): os.makedirs(report_dir)
  return report_dir

def get_connection():
  try:
    return mariadb.connect(**DB_CONFIG)
  except mariadb.Error as e:
    print(f"❌ Error DB: {e}")
    sys.exit(1)

def limpiar_url(url_completa):
  try:
    if not url_completa.startswith(('http://', 'https://')):
      url_completa = 'http://' + url_completa
    parsed = urlparse(url_completa)
    return parsed.netloc if parsed.netloc else url_completa
  except:
    return url_completa

def generar_graficas():
  print("📊 Generando reportes de Ciberseguridad (V5 - Corregido)...")
  save_path = crear_estructura_carpetas()
  conn = get_connection()

  # 1. CONSUMO
  print("   -> [1/6] Consumo...")
  df_act = pd.read_sql("SELECT user_ip, SUM(total_bytes)/1024/1024 as mb FROM v_activity_log GROUP BY user_ip", conn)
  if not df_act.empty:
    # Ajustar tamaño de figura según cantidad de etiquetas para evitar solapamiento
    num_labels = len(df_act)
    # ancho base de 10, aumentar si hay muchas IPs
    width = max(10, num_labels * 0.5)
    # si hay demasiadas etiquetas, usar rotación vertical y letra más pequeña
    rotation = 45
    xtick_fontsize = 8
    if num_labels > 30:
      rotation = 90
      xtick_fontsize = 6
      width = max(12, num_labels * 0.3)

    plt.figure(figsize=(width, 6))
    barras = plt.bar(df_act['user_ip'], df_act['mb'], color='#3498db', edgecolor='black')
    plt.title('Consumo de Datos (MB)', fontsize=14)
    plt.xlabel('Usuario')
    # rotar etiquetas y ajustar alineación/fuente
    plt.xticks(rotation=rotation, ha='right', fontsize=xtick_fontsize)
    # añadir un poco de espacio en el fondo si las etiquetas rotadas se cortan
    plt.subplots_adjust(bottom=0.25)
    for bar in barras:
      if bar.get_height() > 0:
        plt.text(bar.get_x() + bar.get_width()/2., bar.get_height(), f'{bar.get_height():.1f}', ha='center', va='bottom', fontsize=9)
    plt.tight_layout()
    plt.savefig(os.path.join(save_path, "1_Consumo_Datos.png"))
    plt.close()

  # 2. TIEMPO
  print("   -> [2/6] Tiempo...")
  df_time = pd.read_sql("SELECT user_ip, SUM(duration_seconds)/60 as minutos FROM v_activity_log GROUP BY user_ip ORDER BY minutos DESC", conn)
  if not df_time.empty and df_time['minutos'].sum() > 0:
    total = df_time['minutos'].sum()
    df_time['pct'] = df_time['minutos'] / total
    df_main = df_time[df_time['pct'] >= 0.02].copy()
    df_other = df_time[df_time['pct'] < 0.02]
    if not df_other.empty:
      df_main = pd.concat([df_main, pd.DataFrame({'user_ip': [f'Otros ({len(df_other)})'], 'minutos': [df_other['minutos'].sum()]})], ignore_index=True)
    plt.figure(figsize=(10, 8))
    plt.pie(df_main['minutos'], labels=df_main['user_ip'], autopct=lambda p: f'{p:.1f}%' if p > 2 else '', startangle=140, colors=plt.cm.Pastel1.colors)
    plt.gca().add_artist(plt.Circle((0,0),0.65,fc='white'))
    plt.title('Tiempo de Navegación', fontsize=16)
    plt.tight_layout()
    plt.savefig(os.path.join(save_path, "2_Tiempo_Actividad.png"))
    plt.close()

  # 3. PROTOCOLOS
  print("   -> [3/6] Protocolos...")
  df_proto = pd.read_sql("SELECT protocol, COUNT(*) as count FROM block_events GROUP BY protocol", conn)
  if not df_proto.empty:
    plt.figure(figsize=(8, 6))
    plt.barh(df_proto['protocol'], df_proto['count'], color='#e74c3c', edgecolor='black')
    plt.title('Protocolos Bloqueados', fontsize=14)
    plt.tight_layout()
    plt.savefig(os.path.join(save_path, "3_Protocolos_Bloqueados.png"))
    plt.close()

  # 4. PUERTOS
  print("   -> [4/6] Puertos...")
  df_ports = pd.read_sql("SELECT dst_port, COUNT(*) as count FROM block_events WHERE dst_port > 0 GROUP BY dst_port ORDER BY count DESC LIMIT 10", conn)
  if not df_ports.empty:
    plt.figure(figsize=(10, 6))
    plt.bar(df_ports['dst_port'].astype(str), df_ports['count'], color='#8e44ad', edgecolor='black')
    plt.title('Top Puertos Atacados', fontsize=14)
    plt.tight_layout()
    plt.savefig(os.path.join(save_path, "4_Top_Puertos.png"))
    plt.close()

  # 5. SITIOS WEB (CORREGIDO)
  print("   -> [5/6] Sitios Web...")
  df_urls = pd.read_sql("SELECT domain FROM page_blocks", conn) # Usamos la nueva columna 'domain' optimizada
  if not df_urls.empty:
    # Ya no necesitamos limpiar_url aquí porque el bridge lo guarda limpio en 'domain'
    # Pero por seguridad si hay nulos, llenamos
    df_urls['domain'] = df_urls['domain'].fillna('unknown')
    
    df_sites = df_urls['domain'].value_counts().reset_index()
    df_sites.columns = ['sitio', 'count']
    
    total = df_sites['count'].sum()
    df_sites['pct'] = df_sites['count'] / total
    
    df_main = df_sites[df_sites['pct'] >= 0.02].copy()
    df_other = df_sites[df_sites['pct'] < 0.02]
    
    # --- AQUÍ ESTABA EL ERROR (CORREGIDO) ---
    if not df_other.empty:
      # Usamos df_other consistentemente
      df_main = pd.concat([df_main, pd.DataFrame({'sitio': [f'Otros ({len(df_other)})'], 'count': [df_other['count'].sum()]})], ignore_index=True)

    plt.figure(figsize=(10, 8))
    colores = plt.cm.Reds(np.linspace(0.3, 0.8, len(df_main)))
    plt.pie(df_main['count'], labels=df_main['sitio'], autopct=lambda p: f'{p:.1f}%' if p > 2 else '', startangle=140, colors=colores)
    plt.title('Top Sitios Prohibidos', fontsize=14)
    plt.tight_layout()
    plt.savefig(os.path.join(save_path, "5_Bloqueos_Web.png"))
    plt.close()
  else:
    print("   ⚠️ No hay datos de bloqueos web.")

  # 6. TOP ATACANTES
  print("   -> [6/6] Atacantes...")
  # Ajuste: block_events ahora usa event_time, no start_time. Y users tiene ip_address binaria.
  query_attackers = """
    SELECT INET6_NTOA(u.ip_address) as ip_atacante, COUNT(*) as intentos
    FROM block_events b
    JOIN users u ON b.user_id = u.id
    GROUP BY u.ip_address
    ORDER BY intentos DESC
    LIMIT 10
  """
  df_attackers = pd.read_sql(query_attackers, conn)
  
  if not df_attackers.empty:
    plt.figure(figsize=(10, 6))
    barras = plt.barh(df_attackers['ip_atacante'], df_attackers['intentos'], color='#c0392b', edgecolor='black')
    plt.title('Top IPs Bloqueadas por el Firewall (Atacantes)', fontsize=14)
    plt.xlabel('Cantidad de Intentos Bloqueados')
    plt.grid(axis='x', linestyle='--', alpha=0.5)
    plt.gca().invert_yaxis()
    plt.tight_layout()
    plt.savefig(os.path.join(save_path, "6_Top_Atacantes.png"))
    plt.close()
  else:
    print("   ⚠️ No hay datos de atacantes.")

  conn.close()
  print(f"\n✅ ¡Reporte Completo Listo! Carpeta: {os.path.abspath(save_path)}")

if __name__ == "__main__":
  generar_graficas()
