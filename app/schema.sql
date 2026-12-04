-- GymBook database schema (SQLite)
-- Integrity rules are enforced here as well as in application code (defence in depth).

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    email            TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    full_name        TEXT    NOT NULL,
    password_hash    TEXT    NOT NULL,
    role             TEXT    NOT NULL DEFAULT 'member'
                             CHECK (role IN ('member', 'trainer', 'admin')),
    is_active        INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    failed_logins    INTEGER NOT NULL DEFAULT 0,
    locked_until     REAL,
    session_version  INTEGER NOT NULL DEFAULT 1,
    created_at       TEXT    NOT NULL DEFAULT (datetime('now')),
    last_login_at    TEXT
);

CREATE TABLE IF NOT EXISTS gym_classes (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    title         TEXT    NOT NULL CHECK (length(title) BETWEEN 3 AND 100),
    description   TEXT    NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
    trainer_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    location      TEXT    NOT NULL CHECK (length(location) BETWEEN 2 AND 80),
    start_time    TEXT    NOT NULL,             -- 'YYYY-MM-DD HH:MM' (local time)
    duration_min  INTEGER NOT NULL CHECK (duration_min BETWEEN 15 AND 240),
    capacity      INTEGER NOT NULL CHECK (capacity BETWEEN 1 AND 100),
    created_at    TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_at    TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS bookings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    class_id    INTEGER NOT NULL REFERENCES gym_classes(id) ON DELETE CASCADE,
    status      TEXT    NOT NULL DEFAULT 'booked' CHECK (status IN ('booked', 'cancelled')),
    created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_at  TEXT    NOT NULL DEFAULT (datetime('now')),
    UNIQUE (user_id, class_id)
);

-- Audit log deliberately has no foreign key so records survive user deletion.
CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER,
    action      TEXT    NOT NULL,
    detail      TEXT    NOT NULL DEFAULT '',
    ip          TEXT,
    created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_classes_start   ON gym_classes(start_time);
CREATE INDEX IF NOT EXISTS idx_classes_trainer ON gym_classes(trainer_id);
CREATE INDEX IF NOT EXISTS idx_bookings_class  ON bookings(class_id, status);
CREATE INDEX IF NOT EXISTS idx_audit_created   ON audit_log(created_at);
