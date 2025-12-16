import mariadb
import sys
import os
import shutil

# --- CONFIGURACIÓN ---
DB_CONFIG = {
  'user': 'root',
  'password': 'root',
  'host': '127.0.0.1',
  'port': 3306,
  'database': 'pfsense_monitoring'
}

def limpiar_archivos():
  print("🧹 Limpiando archivos locales...")
  
  # 1. Borrar carpeta de reportes
  carpeta_reportes = "Reportes_Red"
  if os.path.exists(carpeta_reportes):
    try:
      shutil.rmtree(carpeta_reportes)
      print(f"   -> Carpeta '{carpeta_reportes}' eliminada.")
    except Exception as e:
      print(f"   -> Error borrando carpeta: {e}")

  # 2. Borrar imágenes sueltas en la raíz
  archivos_a_borrar = [
    "grafica_tiempo.png", "grafica_consumo.png",
    "1_Consumo_Datos.png", "2_Tiempo_Actividad.png", 
    "3_Protocolos_Bloqueados.png", "4_Top_Puertos.png", 
    "5_Bloqueos_Web.png", "dashboard_completo.png",
    "reporte_tiempo.png", "reporte_consumo.png"
  ]
  
  for archivo in archivos_a_borrar:
    if os.path.exists(archivo):
      os.remove(archivo)
      print(f"   -> Archivo '{archivo}' eliminado.")

def reiniciar_bd():
  try:
    conn = mariadb.connect(**DB_CONFIG)
    cursor = conn.cursor()
    
    print("🔥 Iniciando purga de Base de Datos...")
    
    # Desactivar chequeo de llaves foráneas para poder borrar en cualquier orden
    cursor.execute("SET FOREIGN_KEY_CHECKS = 0;")
    
    # Lista de tablas a vaciar
    tablas = [
      "daily_reports", 
      "page_blocks", 
      "block_events", 
      "activity_log", 
      "users"
    ]
    
    for tabla in tablas:
      print(f"   -> Vaciando tabla: {tabla}...")
      cursor.execute(f"TRUNCATE TABLE {tabla};")
    
    # Reactivar seguridad
    cursor.execute("SET FOREIGN_KEY_CHECKS = 1;")
    
    conn.commit() # Asegurar cambios (aunque TRUNCATE suele ser autocommit)
    conn.close()
    print("✅ Base de Datos limpia y lista para nueva PoC.")
      
  except mariadb.Error as e:
    print(f"❌ Error en la Base de Datos: {e}")
    sys.exit(1)

if __name__ == "__main__":
  print("⚠️  ADVERTENCIA DE SEGURIDAD ⚠️")
  print("Esto borrará TODOS los registros de usuarios, logs y reportes.")
  print("La estructura de la base de datos (tablas, vistas) SE MANTENDRÁ.")
  
  confirmacion = input("\n¿Estás seguro que quieres reiniciar todo? (escribe 'si' para confirmar): ")
  
  if confirmacion.lower() == "si":
    reiniciar_bd()
    limpiar_archivos()
    print("\n✨ ¡Sistema como nuevo! Puedes correr el simulador otra vez.")
  else:
    print("🛑 Operación cancelada.")
