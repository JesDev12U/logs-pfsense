import socket
import time
import random

# --- CONFIGURACIÓN ---
TARGET_IP = "127.0.0.1"
TARGET_PORT = 5140

# --- ACTORES (Tus Usuarios Falsos) ---
USERS = [
  "192.168.128.10", # Windows 11 (Usuario Normal)
  "192.168.128.50", # iPhone (Usuario de Redes Sociales)
  "192.168.128.51", # Laptop Invitado (Streaming)
]
ATTACKER_IP = "192.168.128.11" # Kali Linux (El Hacker Bloqueado)

# --- SITIOS WEB ---
SITES_ALLOWED = [
  "http://www.google.com", "https://outlook.office365.com", 
  "https://www.wikipedia.org", "http://moodle.escuela.edu",
  "https://aws.amazon.com", "https://github.com"
]
SITES_HEAVY = [
  "https://www.youtube.com/watch?v=video123", 
  "https://www.netflix.com/browse", 
  "https://www.twitch.tv/streamer",
  "https://disneyplus.com/movies"
]
SITES_BLOCKED = [
  "http://www.playboy.com", "http://casino-royale.com", 
  "http://free-minecraft-hacks.ru", "http://phishing-bank.com",
  "http://darkweb-market.onion.link"
]

# --- PUERTOS PARA ATAQUES ---
ATTACK_PORTS = [22, 23, 80, 443, 445, 3389, 8080, 1433, 21] 

def send_log(sock, message):
  sock.sendto(message.encode('utf-8'), (TARGET_IP, TARGET_PORT))

def generate_firewall_log(ip_src, action="pass", is_attack=False):
  # Simula el formato CSV de pfSense que espera tu Bridge V5
  # Estructura clave para el bridge: ... proto_name, len, src_ip, dst_ip, src_port, dst_port ...
  
  if action == "block" or is_attack:
    dst_port = random.choice(ATTACK_PORTS)
    proto_id = "6" if random.random() > 0.3 else "17" # TCP o UDP
    proto_name = "TCP" if proto_id == "6" else "UDP"
    packet_len = random.randint(40, 60) # Paquetes pequeños (intentos de conexión)
    reason = "match"
    act_str = "block"
  else:
    dst_port = 443
    proto_id = "6"
    proto_name = "TCP"
    packet_len = random.randint(500, 1500) # Datos reales
    reason = "match"
    act_str = "pass"

  timestamp = time.strftime("%b %d %H:%M:%S")
  
  # Construcción meticulosa para que coincida con los índices del Bridge V5
  # Bridge busca: Internal_Subnet (ip_src)
  # i-2: proto_name
  # i-1: packet_len
  # i+1: dst_ip
  # i+3: dst_port
  
  log = f"<{random.randint(10,180)}>{timestamp} pfSense filterlog: " \
      f"10,10,10,1001,em1,{reason},{act_str},in,4," \
      f"0x0,0,64,1234,0,none,{proto_id},{proto_name},{packet_len}," \
      f"{ip_src},8.8.8.8,12345,{dst_port},0"

  return log

def generate_squid_log(ip_src, type="allow"):
  timestamp = time.time()
  
  if type == "block":
    status = "TCP_DENIED/403"
    url = random.choice(SITES_BLOCKED)
    bytes_transferred = random.randint(100, 500)
  elif type == "heavy":
    status = "TCP_MISS/200"
    url = random.choice(SITES_HEAVY)
    bytes_transferred = random.randint(2000000, 8000000) # MBs
  else:
    status = "TCP_MISS/200"
    url = random.choice(SITES_ALLOWED)
    bytes_transferred = random.randint(5000, 150000) # KBs

  # Formato compatible con Bridge V5
  log = f"{timestamp} 100 {ip_src} {status} {bytes_transferred} GET {url} - HIER_DIRECT/1.1.1.1 text/html"
  return f"Dec 14 10:00:00 pfSense squid: {log}"

def main():
  sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
  print(f"🚀 SIMULADOR V2 (Incluye Ataques) -> {TARGET_IP}:{TARGET_PORT}")
  print("   -> Generando tráfico normal, descargas, bloqueos web y ATAQUES DE RED.")

  try:
    while True:
      # 1. Probabilidad de Evento
      dice = random.random()
      
      # --- CASO A: EL ATACANTE (KALI) ---
      # 15% de probabilidad de que Kali lance una ráfaga de ataques
      if dice < 0.15:
        print(f"🚨 [ATAQUE SIMULADO] {ATTACKER_IP} lanzando fuerza bruta...")
        # Ráfaga rápida de 10-20 paquetes bloqueados
        for _ in range(random.randint(10, 20)):
            send_log(sock, generate_firewall_log(ATTACKER_IP, action="block", is_attack=True))
        time.sleep(0.1)

      # --- CASO B: USUARIOS NORMALES ---
      else:
        user = random.choice(USERS)
        sub_dice = random.random()

        if sub_dice < 0.6: 
          # Navegación normal
          print(f"🌍 {user} navegando...")
          send_log(sock, generate_squid_log(user, "allow"))
          send_log(sock, generate_firewall_log(user, "pass"))
        
        elif sub_dice < 0.8:
          # Streaming (Alto consumo)
          print(f"🎥 {user} viendo 4K...")
          send_log(sock, generate_squid_log(user, "heavy"))
          # Muchos paquetes de firewall para sumar bytes
          for _ in range(5):
            send_log(sock, generate_firewall_log(user, "pass"))
        
        else:
          # Usuario intenta ver sitios prohibidos
          print(f"🚫 {user} acceso denegado a web...")
          send_log(sock, generate_squid_log(user, "block"))

      # Pausa para no saturar tu CPU local
      time.sleep(random.uniform(0.05, 0.3))

  except KeyboardInterrupt:
    print("\n🛑 Simulación detenida.")

if __name__ == "__main__":
  main()
