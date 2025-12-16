import socket

# Escuchar en todas las interfaces, puerto 5140
UDP_IP = "0.0.0.0"
UDP_PORT = 5140

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((UDP_IP, UDP_PORT))

print(f"🕵️  ESCUCHANDO RAW en el puerto {UDP_PORT}...")

while True:
  data, addr = sock.recvfrom(4096)
  mensaje = data.decode('utf-8', errors='ignore')
  print(f"\n[DESDE {addr[0]}] LLEGÓ ESTO:")
  print(mensaje)
