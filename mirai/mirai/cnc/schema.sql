-- Mirai CNC schema (atomic-lab "optimized lab edition")
--
-- Apply with:
--   mysql -u <user> -p <database> < schema.sql
-- or:
--   go run . -init-schema -schema-file schema.sql -db-dsn 'user:pass@tcp(127.0.0.1:3306)/<database>'
--
-- Table and column names match the queries in database.go and remain
-- compatible with the original Mirai admin tooling.
--
-- Password storage:
--   * Users created by this CNC are stored as 'sha256:<64 hex chars>' in the
--     existing `password` column.
--   * Legacy plaintext passwords still work once and are upgraded to the
--     hashed form on the first successful login.
--   * To reset a password manually, store 'sha256:' || sha256hex(password),
--     e.g. on Linux: printf '%s' 'new-password' | sha256sum
--   * api_key stays plaintext because API clients send it on every request.
--
-- Migrating an existing Mirai database:
--   The old schema used short VARCHAR columns and had no unique keys, so
--   CREATE TABLE IF NOT EXISTS will not update it. Apply these once (adjust
--   for duplicates before adding the unique keys):
--     ALTER TABLE users MODIFY COLUMN username VARCHAR(64) NOT NULL;
--     ALTER TABLE users MODIFY COLUMN password VARCHAR(255) NOT NULL;
--     ALTER TABLE users MODIFY COLUMN api_key VARCHAR(255) DEFAULT NULL;
--     ALTER TABLE users ADD UNIQUE KEY uniq_users_username (username);
--     ALTER TABLE users ADD UNIQUE KEY uniq_users_api_key (api_key);
--     ALTER TABLE history MODIFY COLUMN command VARCHAR(1024) NOT NULL;
--     ALTER TABLE history ADD KEY idx_history_user_time (user_id, time_sent);
--   Without the unique username key, CreateUser cannot detect duplicates.
--
-- Lab bootstrap account (inserted only when no `admin` user exists):
--   username: admin
--   password: MiraiLab-ChangeMe!
--   Change this password before exposing the CNC to any network. The stored
--   hash below is sha256("MiraiLab-ChangeMe!").

CREATE TABLE IF NOT EXISTS `users` (
    `id` INT NOT NULL AUTO_INCREMENT,
    `username` VARCHAR(64) NOT NULL,
    `password` VARCHAR(255) NOT NULL,
    `max_bots` INT NOT NULL DEFAULT -1,
    `admin` TINYINT NOT NULL DEFAULT 0,
    `wrc` TINYINT NOT NULL DEFAULT 0,
    `last_paid` INT NOT NULL DEFAULT 0,
    `cooldown` INT NOT NULL DEFAULT 0,
    `duration_limit` INT NOT NULL DEFAULT 0,
    `intvl` INT NOT NULL DEFAULT 0,
    `api_key` VARCHAR(255) DEFAULT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uniq_users_username` (`username`),
    UNIQUE KEY `uniq_users_api_key` (`api_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `history` (
    `id` BIGINT NOT NULL AUTO_INCREMENT,
    `user_id` INT NOT NULL,
    `time_sent` BIGINT NOT NULL,
    `duration` INT NOT NULL,
    `command` VARCHAR(1024) NOT NULL,
    `max_bots` INT NOT NULL,
    PRIMARY KEY (`id`),
    KEY `idx_history_user_time` (`user_id`, `time_sent`),
    KEY `idx_history_user_duration` (`user_id`, `time_sent`, `duration`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `whitelist` (
    `id` INT NOT NULL AUTO_INCREMENT,
    `prefix` VARCHAR(45) NOT NULL,
    `netmask` TINYINT UNSIGNED NOT NULL DEFAULT 32,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uniq_whitelist_prefix_mask` (`prefix`, `netmask`),
    CONSTRAINT `chk_whitelist_netmask` CHECK (`netmask` <= 32)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Bootstrap admin. INSERT ... WHERE NOT EXISTS keeps this idempotent and never
-- overwrites an existing account named `admin`.
INSERT INTO `users` (`username`, `password`, `max_bots`, `admin`, `wrc`, `last_paid`, `cooldown`, `duration_limit`, `intvl`, `api_key`)
SELECT 'admin', 'sha256:add3bb471cf2f7102fdfe8f3b9b155f3f09fdfbfccdd66294c5d781b1baf12f6', -1, 1, 0, 0, 0, 0, 0, NULL
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM `users` WHERE `username` = 'admin');
