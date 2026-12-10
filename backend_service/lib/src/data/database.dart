import 'dart:io';

import 'package:sqlite3/sqlite3.dart';

import '../security/crypto_utils.dart';

/// Opens the SQLite database and applies the schema.
///
/// Why SQLite: it is a real transactional (ACID) database that needs no
/// separate server, which makes the project easy to run for a demo while still
/// giving us atomic compare-and-set updates for the session state machine.
Database openDatabase(String path) {
  final Database db;
  if (path == ':memory:') {
    db = sqlite3.openInMemory();
  } else {
    final file = File(path);
    file.parent.createSync(recursive: true);
    db = sqlite3.open(path);
    db.execute('PRAGMA journal_mode = WAL;');
  }
  db.execute('PRAGMA foreign_keys = ON;');
  db.execute('PRAGMA busy_timeout = 5000;');
  _migrate(db);
  _migrateServerIdentity(db);
  return db;
}

/// Stable identity of this server installation (survives restarts and IP
/// changes). The phone recognises "its" server by this id instead of by an
/// address, so the server can move to any network.
///
/// [fixed] pins the id (cloud hosts whose disk is wiped on restart).
String loadServerId(Database db, {String? fixed}) {
  if (fixed != null) {
    db.execute(
      "INSERT INTO server_meta (key, value) VALUES ('server_id', ?) "
      'ON CONFLICT(key) DO UPDATE SET value = excluded.value',
      [fixed],
    );
    return fixed;
  }
  final rows = db.select("SELECT value FROM server_meta WHERE key = 'server_id'");
  if (rows.isNotEmpty) return rows.first['value'] as String;
  final id = secureToken(9); // 72 bits, 12 URL-safe characters
  db.execute("INSERT INTO server_meta (key, value) VALUES ('server_id', ?)", [id]);
  return id;
}

void _migrateServerIdentity(Database db) {
  db.execute(
    'CREATE TABLE IF NOT EXISTS server_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)',
  );
  // token_ref = SHA-256(token_hash): a public reference to an access token,
  // used by the server-identity proof without ever sending the token.
  final cols = {
    for (final r in db.select('PRAGMA table_info(mobile_tokens)')) r['name'] as String,
  };
  if (!cols.contains('token_ref')) {
    db.execute('ALTER TABLE mobile_tokens ADD COLUMN token_ref TEXT');
  }
  db.execute('CREATE INDEX IF NOT EXISTS idx_tokens_ref ON mobile_tokens(token_ref)');
  final missing = db.select('SELECT token_hash FROM mobile_tokens WHERE token_ref IS NULL');
  for (final r in missing) {
    final h = r['token_hash'] as String;
    db.execute('UPDATE mobile_tokens SET token_ref = ? WHERE token_hash = ?', [sha256Hex(h), h]);
  }
}

void _migrate(Database db) {
  db.execute('''
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
  display_name  TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  created_at    INTEGER NOT NULL
);

-- Access tokens of the mobile app (only the SHA-256 of the token is stored).
CREATE TABLE IF NOT EXISTS mobile_tokens (
  token_hash  TEXT PRIMARY KEY,
  user_id     INTEGER NOT NULL REFERENCES users(id),
  device_name TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  revoked_at  INTEGER
);

-- QR login sessions and their state machine.
CREATE TABLE IF NOT EXISTS qr_sessions (
  id                 TEXT PRIMARY KEY,
  nonce_hash         TEXT NOT NULL,
  browser_token_hash TEXT NOT NULL,
  status             TEXT NOT NULL CHECK (status IN
                       ('pending','scanned','approved','consumed',
                        'rejected','expired','cancelled')),
  match_code         TEXT NOT NULL,
  ticket_hash        TEXT,
  created_at         INTEGER NOT NULL,
  expires_at         INTEGER NOT NULL,
  scanned_at         INTEGER,
  decided_at         INTEGER,
  consumed_at        INTEGER,
  closed_at          INTEGER,
  user_id            INTEGER REFERENCES users(id),
  device_name        TEXT,
  mobile_token_hash  TEXT,
  browser_ip         TEXT,
  browser_user_agent TEXT,
  browser_name       TEXT,
  browser_os         TEXT,
  origin             TEXT,
  scan_ip            TEXT,
  reason             TEXT
);
CREATE INDEX IF NOT EXISTS idx_qr_status_exp ON qr_sessions(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_qr_user ON qr_sessions(user_id, created_at);

-- Browser sessions created after a successful QR approval.
-- UNIQUE(qr_session_id) guarantees at the database level that one QR session
-- can never produce more than one logged-in browser session.
CREATE TABLE IF NOT EXISTS web_sessions (
  token_hash    TEXT PRIMARY KEY,
  user_id       INTEGER NOT NULL REFERENCES users(id),
  qr_session_id TEXT NOT NULL UNIQUE REFERENCES qr_sessions(id),
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL,
  revoked_at    INTEGER,
  ip            TEXT,
  user_agent    TEXT
);

-- Security audit trail.
CREATE TABLE IF NOT EXISTS audit_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  ts         INTEGER NOT NULL,
  event      TEXT NOT NULL,
  severity   TEXT NOT NULL CHECK (severity IN ('info','warning','critical')),
  session_id TEXT,
  user_id    INTEGER,
  ip         TEXT,
  details    TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
''');
}
