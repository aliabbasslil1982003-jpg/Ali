import 'dart:isolate';

import 'package:sqlite3/sqlite3.dart';

import '../core/api_error.dart';
import '../core/clock.dart';
import '../core/config.dart';
import '../security/crypto_utils.dart';
import 'audit_log.dart';

/// Authenticated mobile-app caller.
class MobileIdentity {
  const MobileIdentity({
    required this.userId,
    required this.username,
    required this.displayName,
    required this.deviceName,
    required this.tokenHash,
  });

  final int userId;
  final String username;
  final String displayName;
  final String deviceName;
  final String tokenHash;
}

/// Authenticated browser session (after a successful QR login).
class WebIdentity {
  const WebIdentity({
    required this.userId,
    required this.username,
    required this.displayName,
    required this.qrSessionId,
    required this.tokenHash,
    required this.createdAt,
    required this.expiresAt,
  });

  final int userId;
  final String username;
  final String displayName;
  final String qrSessionId;
  final String tokenHash;
  final int createdAt;
  final int expiresAt;
}

/// Account management for the demo: password login of the mobile app,
/// bearer-token validation, brute-force lockout and browser sessions.
class AuthService {
  AuthService(
    this._db,
    this._clock,
    this._config,
    this._audit, {
    this.serverId = 'test-server0',
  }) : _hasher = PasswordHasher(iterations: _config.pbkdf2Iterations) {
    // A real hash used to spend the same CPU time for unknown usernames, so
    // response time does not reveal whether a username exists.
    _dummyHash = _hasher.hash('dummy-password-for-timing');
  }

  static const webCookieName = 'qrl_session';
  static final usernamePattern = RegExp(r'^[A-Za-z0-9_.-]{3,32}$');
  static final tokenPattern = RegExp(r'^[A-Za-z0-9_-]{43}$');

  final Database _db;
  final Clock _clock;
  final ServerConfig _config;
  final AuditLog _audit;
  final PasswordHasher _hasher;

  /// Stable identity of this server installation.
  final String serverId;
  late final String _dummyHash;

  final _failedAttempts = <String, List<int>>{};
  final _lockedUntil = <String, int>{};

  /// Creates the demo accounts on first start.
  void seedDemoUsers() {
    final count = _db.select('SELECT COUNT(*) AS c FROM users').first['c'] as int;
    if (count > 0) return;
    createUser('hussein', 'حسين عبد الأمير', 'Hussein@2026');
    createUser('demo', 'مستخدم تجريبي', 'Demo@2026');
  }

  int createUser(String username, String displayName, String password) {
    _db.execute(
      'INSERT INTO users (username, display_name, password_hash, created_at) '
      'VALUES (?, ?, ?, ?)',
      [username, displayName, _hasher.hash(password), _clock.nowMs()],
    );
    return _db.lastInsertRowId;
  }

  Future<Map<String, Object?>> login({
    required String username,
    required String password,
    required String deviceName,
    required String ip,
  }) async {
    if (!usernamePattern.hasMatch(username) ||
        password.isEmpty ||
        password.length > 128) {
      throw ApiError.invalidCredentials;
    }
    final key = username.toLowerCase();
    final now = _clock.nowMs();

    final locked = _lockedUntil[key];
    if (locked != null && locked > now) {
      _audit.record(
        'auth.login_blocked_locked',
        severity: Severity.warning,
        ip: ip,
        details: {'username': username},
      );
      throw ApiError.accountLocked(Duration(milliseconds: locked - now));
    }

    final rows = _db.select(
      'SELECT id, username, display_name, password_hash FROM users WHERE username = ?',
      [username],
    );
    final hash = rows.isEmpty ? _dummyHash : rows.first['password_hash'] as String;
    // PBKDF2 is CPU heavy; run it on another isolate so the server keeps
    // serving other requests (SSE, polling) while a password is verified.
    final ok = await Isolate.run(() => PasswordHasher.verify(password, hash));

    if (rows.isEmpty || !ok) {
      _registerFailure(key, ip, username);
      throw ApiError.invalidCredentials;
    }

    _failedAttempts.remove(key);
    _lockedUntil.remove(key);
    final user = rows.first;
    final token = secureToken(32);
    final expiresAt = now + _config.mobileTokenTtl.inMilliseconds;
    final device = sanitizeDeviceName(deviceName);
    final tokenHash = sha256Hex(token);
    _db.execute(
      'INSERT INTO mobile_tokens (token_hash, token_ref, user_id, device_name, created_at, expires_at) '
      'VALUES (?, ?, ?, ?, ?, ?)',
      [tokenHash, sha256Hex(tokenHash), user['id'], device, now, expiresAt],
    );
    _audit.record(
      'auth.login_success',
      userId: user['id'] as int,
      ip: ip,
      details: {'device': device},
    );
    return {
      'accessToken': token,
      'tokenType': 'Bearer',
      'expiresAt': _iso(expiresAt),
      'user': {
        'id': user['id'],
        'username': user['username'],
        'displayName': user['display_name'],
      },
      'deviceName': device,
      'serverId': serverId,
    };
  }

  /// Server-identity proof (challenge–response).
  ///
  /// When the phone finds its server at a NEW address (another network, a new
  /// DHCP lease, an address taken from a QR code) it must not send its bearer
  /// token there blindly. It sends instead `tokenRef = SHA256(SHA256(token))`
  /// and a random challenge; only the genuine server, which stores
  /// `SHA256(token)`, can answer `HMAC(SHA256(token), "…|serverId|challenge")`.
  /// The phone recomputes the HMAC and switches only if it matches.
  Map<String, Object?> serverProof({
    required String tokenRef,
    required String challenge,
  }) {
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(tokenRef) ||
        !RegExp(r'^[A-Za-z0-9_-]{22,128}$').hasMatch(challenge)) {
      throw ApiError.badRequest;
    }
    final rows = _db.select(
      'SELECT token_hash FROM mobile_tokens '
      'WHERE token_ref = ? AND revoked_at IS NULL AND expires_at > ?',
      [tokenRef, _clock.nowMs()],
    );
    if (rows.isEmpty) throw ApiError.unauthorized;
    return {
      'serverId': serverId,
      'proof': hmacSha256Hex(
        rows.first['token_hash'] as String,
        serverProofMessage(serverId, challenge),
      ),
    };
  }

  void _registerFailure(String key, String ip, String username) {
    final now = _clock.nowMs();
    final list = _failedAttempts.putIfAbsent(key, () => [])
      ..removeWhere((t) => t <= now - _config.failedLoginWindow.inMilliseconds)
      ..add(now);
    _audit.record(
      'auth.login_failed',
      severity: Severity.warning,
      ip: ip,
      details: {'username': username, 'recentFailures': list.length},
    );
    if (list.length >= _config.maxFailedLogins) {
      _lockedUntil[key] = now + _config.lockoutDuration.inMilliseconds;
      list.clear();
      _audit.record(
        'auth.account_locked',
        severity: Severity.critical,
        ip: ip,
        details: {
          'username': username,
          'lockSeconds': _config.lockoutDuration.inSeconds,
        },
      );
    }
  }

  /// Validates `Authorization: Bearer <token>` of the mobile app.
  MobileIdentity authenticate(String? authorization) {
    final token = _bearer(authorization);
    if (token == null) throw ApiError.unauthorized;
    final rows = _db.select(
      'SELECT t.token_hash, t.device_name, u.id, u.username, u.display_name '
      'FROM mobile_tokens t JOIN users u ON u.id = t.user_id '
      'WHERE t.token_hash = ? AND t.revoked_at IS NULL AND t.expires_at > ?',
      [sha256Hex(token), _clock.nowMs()],
    );
    if (rows.isEmpty) throw ApiError.unauthorized;
    final r = rows.first;
    return MobileIdentity(
      userId: r['id'] as int,
      username: r['username'] as String,
      displayName: r['display_name'] as String,
      deviceName: r['device_name'] as String,
      tokenHash: r['token_hash'] as String,
    );
  }

  void logout(MobileIdentity who, String ip) {
    _db.execute(
      'UPDATE mobile_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL',
      [_clock.nowMs(), who.tokenHash],
    );
    _audit.record('auth.logout', userId: who.userId, ip: ip);
  }

  Map<String, Object?> profile(MobileIdentity who) => {
    'user': {
      'id': who.userId,
      'username': who.username,
      'displayName': who.displayName,
    },
    'deviceName': who.deviceName,
  };

  // ---- Browser sessions --------------------------------------------------

  WebIdentity authenticateWeb(String? cookieHeader) {
    final token = readCookie(cookieHeader, webCookieName);
    if (token == null || !tokenPattern.hasMatch(token)) {
      throw ApiError.unauthorized;
    }
    final rows = _db.select(
      'SELECT w.token_hash, w.qr_session_id, w.created_at, w.expires_at, '
      'u.id, u.username, u.display_name '
      'FROM web_sessions w JOIN users u ON u.id = w.user_id '
      'WHERE w.token_hash = ? AND w.revoked_at IS NULL AND w.expires_at > ?',
      [sha256Hex(token), _clock.nowMs()],
    );
    if (rows.isEmpty) throw ApiError.unauthorized;
    final r = rows.first;
    return WebIdentity(
      userId: r['id'] as int,
      username: r['username'] as String,
      displayName: r['display_name'] as String,
      qrSessionId: r['qr_session_id'] as String,
      tokenHash: r['token_hash'] as String,
      createdAt: r['created_at'] as int,
      expiresAt: r['expires_at'] as int,
    );
  }

  void logoutWeb(WebIdentity who, String ip) {
    _db.execute(
      'UPDATE web_sessions SET revoked_at = ? WHERE token_hash = ?',
      [_clock.nowMs(), who.tokenHash],
    );
    _audit.record(
      'web.logout',
      userId: who.userId,
      sessionId: who.qrSessionId,
      ip: ip,
    );
  }

  // ---- Helpers -------------------------------------------------------------

  static String? _bearer(String? header) {
    if (header == null) return null;
    final m = RegExp(r'^Bearer ([A-Za-z0-9_-]{43})$').firstMatch(header.trim());
    return m?.group(1);
  }

  static String? readCookie(String? header, String name) {
    if (header == null) return null;
    for (final part in header.split(';')) {
      final i = part.indexOf('=');
      if (i <= 0) continue;
      if (part.substring(0, i).trim() == name) {
        return part.substring(i + 1).trim();
      }
    }
    return null;
  }

  static String sanitizeDeviceName(String raw) {
    final cleaned = raw
        .replaceAll(RegExp(r'[\x00-\x1F\x7F<>]'), '')
        .trim();
    if (cleaned.isEmpty) return 'جهاز Android';
    return cleaned.length > 48 ? cleaned.substring(0, 48) : cleaned;
  }

  static String _iso(int ms) =>
      DateTime.fromMillisecondsSinceEpoch(ms, isUtc: true).toIso8601String();
}
