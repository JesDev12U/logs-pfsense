DROP DATABASE IF EXISTS pfsense_monitoring;
CREATE DATABASE pfsense_monitoring CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;
USE pfsense_monitoring;

-- 1. USUARIOS (Simplificada)
CREATE TABLE users (
  id              BINARY(16) NOT NULL PRIMARY KEY,
  ip_address      VARBINARY(16) NOT NULL, -- IPv4/IPv6 binario
  hostname        VARCHAR(255),           -- Opcional, si logras resolver DNS
  user_alias      VARCHAR(50),            -- "Hacker", "Empleado", etc.
  registered_at   DATETIME DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT uq_users_ip UNIQUE (ip_address)
) ENGINE=InnoDB;

-- 2. LOG DE ACTIVIDAD (Sesiones de navegación)
CREATE TABLE activity_log (
  id               BINARY(16) NOT NULL PRIMARY KEY,
  user_id          BINARY(16) NOT NULL,
  start_time       DATETIME NOT NULL,
  end_time         DATETIME NOT NULL,     -- Aquí SI necesitamos fin para calcular duración
  duration_seconds INT GENERATED ALWAYS AS (TIMESTAMPDIFF(SECOND, start_time, end_time)) VIRTUAL,
  total_bytes      BIGINT DEFAULT 0,      -- Renombrado para claridad
  created_at       DATETIME DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_act_user (user_id),
  INDEX idx_act_date (start_time),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 3. EVENTOS DE BLOQUEO (Firewall - Instantáneos)
CREATE TABLE block_events (
  id          BINARY(16) NOT NULL PRIMARY KEY,
  user_id     BINARY(16) NOT NULL,
  ip_blocked  VARBINARY(16) NOT NULL, -- IP Origen del ataque o Destino prohibido
  dst_port    INT DEFAULT 0,
  protocol    VARCHAR(10),            -- TCP, UDP, ICMP
  reason      VARCHAR(255),
  event_time  DATETIME NOT NULL,      -- Solo una fecha, es un evento puntual
  country     VARCHAR(2),             -- Nuevo: Para futuro mapa de calor (MX, US, CN)
  created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_blk_user (user_id),
  INDEX idx_blk_port (dst_port),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 4. BLOQUEOS WEB (Squid - Instantáneos)
CREATE TABLE page_blocks (
  id            BINARY(16) NOT NULL PRIMARY KEY,
  user_id       BINARY(16) NOT NULL,
  url           TEXT NOT NULL,
  domain        VARCHAR(255),          -- Nuevo: Guardar solo "facebook.com" para agrupar fácil
  category      VARCHAR(50),           -- "Sitio Prohibido", "Adultos", etc.
  http_method   VARCHAR(10) DEFAULT 'GET',
  response_code INT DEFAULT 403,
  event_time    DATETIME NOT NULL,     -- Solo una fecha
  created_at    DATETIME DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_pg_user (user_id),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Vista para facilitar las gráficas en Python
CREATE OR REPLACE VIEW v_activity_log AS
SELECT
  LOWER(HEX(a.id)) AS id,
  INET6_NTOA(u.ip_address) AS user_ip,
  u.user_alias,
  a.start_time,
  a.end_time,
  a.duration_seconds,
  a.total_bytes
FROM activity_log a
JOIN users u ON a.user_id = u.id;