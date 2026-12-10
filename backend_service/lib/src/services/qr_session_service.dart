import 'package:sqlite3/sqlite3.dart';

import '../core/api_error.dart';
import '../core/clock.dart';
import '../core/config.dart';
import '../security/crypto_utils.dart';
import 'audit_log.dart';
import 'auth_service.dart';
import 'event_hub.dart';
import 'qr_svg.dart';
import 'user_agent.dart';

/// States of a QR login session.
///
/// ```text
///            scan               approve              redeem
///  pending ───────► scanned ───────────► approved ─────────► consumed
///     │                │  reject / wrong code
///     │                └──────────────► rejected
///     │  timeout (pending | scanned | approved) ─► expired
///     └─ browser closed (pending | scanned) ─────► cancelled
/// ```
///
/// `consumed`, `rejected`, `expired` and `cancelled` are terminal: no
/// transition leaves them, which is what makes a QR code single-use.
enum SessionStatus {
  pending,
  scanned,
  approved,
  consumed,
  rejected,
  expired,
  cancelled;

  bool get isTerminal =>
      this == consumed || this == rejected || this == expired || this == cancelled;

  static SessionStatus parse(String s) =>
      SessionStatus.values.firstWhere((e) => e.name == s);
}

class RedeemResult {
  const RedeemResult(this.webToken, this.body);

  final String webToken;
  final Map<String, Object?> body;
}

/// Implements the QR login protocol.
///
/// Every state change is a single SQL `UPDATE … WHERE id = ? AND status = ?`
/// (compare-and-set). SQLite executes each statement atomically, so when two
/// requests race (two phones scanning the same code, a double tap on
/// "approve", replayed requests) exactly one of them sees `updatedRows == 1`
/// and wins; all the others fail safely. The decision is never taken from the
/// client's word: the server re-checks status, expiry, ownership, the one-time
/// ticket and the number-matching code before changing anything.
class QrSessionService {
  QrSessionService(
    this._db,
    this._clock,
    this._config,
    this._audit,
    this._events, {
    this.serverId = 'test-server0',
  });

  /// Payload v2: `QRL2|<server origin>|<serverId>|<sessionId>|<nonce>`.
  /// The origin and server id are PUBLIC routing hints that let a phone on
  /// any network reach the server; the app only uses an address after the
  /// server proves its identity (see [AuthService.serverProof]).
  /// v1 (`QRL1.<sessionId>.<nonce>`) is still accepted when scanning.
  static const payloadPrefix = 'QRL2';
  static final payloadPattern = RegExp(
    r'^(?:QRL1\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})'
    r'|QRL2\|https?://[A-Za-z0-9.\-]+(?::\d{1,5})?\|[A-Za-z0-9_-]{12}\|([A-Za-z0-9_-]{22})\|([A-Za-z0-9_-]{43}))$',
  );
  static final originPattern = RegExp(r'^https?://[A-Za-z0-9.\-]+(?::\d{1,5})?$');

  /// Identity of this server installation, embedded in the QR.
  final String serverId;
  static final sessionIdPattern = RegExp(r'^[A-Za-z0-9_-]{22}$');
  static final tokenPattern = RegExp(r'^[A-Za-z0-9_-]{43}$');

  final Database _db;
  final Clock _clock;
  final ServerConfig _config;
  final AuditLog _audit;
  final SessionEventHub _events;

  // ---------------------------------------------------------------------------
  // 1. Browser: create a session
  // ---------------------------------------------------------------------------

  Map<String, Object?> create({
    required String ip,
    String? userAgent,
    String? origin,
    String? qrOrigin,
  }) {
    final routeOrigin = qrOrigin != null && originPattern.hasMatch(qrOrigin)
        ? qrOrigin
        : 'http://localhost:${_config.port}';
    final now = _clock.nowMs();
    // 128-bit public identifier + 256-bit one-time secret for the QR, and a
    // separate 256-bit secret that never leaves the browser.
    final sessionId = secureToken(16);
    final nonce = secureToken(32);
    final browserToken = secureToken(32);
    final matchCode = secureInt(10, 100).toString();
    final expiresAt = now + _config.qrTtl.inMilliseconds;
    final info = BrowserInfo.parse(userAgent);
    final ua = userAgent == null
        ? null
        : (userAgent.length > 300 ? userAgent.substring(0, 300) : userAgent);

    _db.execute(
      'INSERT INTO qr_sessions (id, nonce_hash, browser_token_hash, status, match_code, '
      'created_at, expires_at, browser_ip, browser_user_agent, browser_name, browser_os, origin) '
      "VALUES (?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?)",
      [
        sessionId,
        sha256Hex(nonce),
        sha256Hex(browserToken),
        matchCode,
        now,
        expiresAt,
        ip,
        ua,
        info.browser,
        info.os,
        origin,
      ],
    );
    _audit.record(
      'qr.session_created',
      sessionId: sessionId,
      ip: ip,
      details: {'browser': info.browser, 'os': info.os},
    );

    // The QR contains the public routing hints (server address + server id),
    // the public session id and the one-time nonce. No password, no user
    // data, no long-lived secret, and not the browser token.
    final payload = '$payloadPrefix|$routeOrigin|$serverId|$sessionId|$nonce';
    return {
      'sessionId': sessionId,
      'browserToken': browserToken,
      'qrPayload': payload,
      'qrImage': renderQrSvgDataUri(payload),
      'status': SessionStatus.pending.name,
      'expiresAt': _iso(expiresAt),
      'serverTime': _iso(now),
      'ttlSeconds': _config.qrTtl.inSeconds,
    };
  }

  // ---------------------------------------------------------------------------
  // 2. Phone: scan (claim) a session
  // ---------------------------------------------------------------------------

  Map<String, Object?> scan({
    required String payload,
    required MobileIdentity who,
    required String ip,
  }) {
    final m = payloadPattern.firstMatch(payload.trim());
    if (m == null) {
      _audit.record(
        'qr.scan_invalid_format',
        severity: Severity.warning,
        userId: who.userId,
        ip: ip,
      );
      throw ApiError.invalidQr;
    }
    final sessionId = m.group(1) ?? m.group(3)!;
    final nonce = m.group(2) ?? m.group(4)!;

    var row = _load(sessionId);
    if (row == null) {
      _audit.record(
        'qr.scan_unknown_session',
        severity: Severity.warning,
        userId: who.userId,
        ip: ip,
      );
      throw ApiError.invalidQr;
    }
    // Verify the secret part first so that someone who only knows the session
    // id learns nothing about the session state.
    if (!constantTimeEquals(sha256Hex(nonce), row['nonce_hash'] as String)) {
      _audit.record(
        'qr.nonce_mismatch',
        severity: Severity.critical,
        sessionId: sessionId,
        userId: who.userId,
        ip: ip,
      );
      throw ApiError.invalidQr;
    }

    row = _expireIfDue(row);
    final status = SessionStatus.parse(row['status'] as String);
    if (status != SessionStatus.pending) {
      throw _scanErrorFor(status, sessionId, who, ip);
    }

    final now = _clock.nowMs();
    final ticket = secureToken(32);
    _db.execute(
      "UPDATE qr_sessions SET status = 'scanned', scanned_at = ?, user_id = ?, "
      'device_name = ?, mobile_token_hash = ?, ticket_hash = ?, scan_ip = ? '
      "WHERE id = ? AND status = 'pending' AND expires_at > ?",
      [
        now,
        who.userId,
        who.deviceName,
        who.tokenHash,
        sha256Hex(ticket),
        ip,
        sessionId,
        now,
      ],
    );
    if (_db.updatedRows != 1) {
      // Lost a race against another scan, or expired in between.
      final current = _expireIfDue(_load(sessionId)!);
      throw _scanErrorFor(
        SessionStatus.parse(current['status'] as String),
        sessionId,
        who,
        ip,
      );
    }

    _audit.record(
      'qr.scanned',
      sessionId: sessionId,
      userId: who.userId,
      ip: ip,
      details: {'device': who.deviceName},
    );
    _events.publish(sessionId, SessionStatus.scanned.name);

    // Number matching: the browser shows the real code, the phone gets it
    // mixed with two decoys and the user must pick the one on the screen.
    final correct = row['match_code'] as String;
    final options = <String>{correct};
    while (options.length < 3) {
      options.add(secureInt(10, 100).toString());
    }
    final shuffled = options.toList();
    secureShuffle(shuffled);

    final expiresAt = row['expires_at'] as int;
    return {
      'sessionId': sessionId,
      'ticket': ticket,
      'status': SessionStatus.scanned.name,
      'request': {
        'browser': row['browser_name'],
        'os': row['browser_os'],
        'ip': row['browser_ip'],
        'origin': row['origin'],
        'createdAt': _iso(row['created_at'] as int),
        'expiresAt': _iso(expiresAt),
        'serverTime': _iso(now),
        'remainingSeconds': ((expiresAt - now) / 1000).floor(),
      },
      'matchOptions': shuffled,
      'account': {'username': who.username, 'displayName': who.displayName},
    };
  }

  ApiError _scanErrorFor(
    SessionStatus status,
    String sessionId,
    MobileIdentity who,
    String ip,
  ) {
    switch (status) {
      case SessionStatus.expired:
        _audit.record(
          'qr.scan_expired',
          severity: Severity.warning,
          sessionId: sessionId,
          userId: who.userId,
          ip: ip,
        );
        return ApiError.sessionExpired;
      case SessionStatus.cancelled:
        return ApiError.sessionCancelled;
      case SessionStatus.rejected:
        return ApiError.sessionClosed;
      case SessionStatus.pending:
      case SessionStatus.scanned:
      case SessionStatus.approved:
      case SessionStatus.consumed:
        _audit.record(
          'qr.replay_attempt',
          severity: Severity.warning,
          sessionId: sessionId,
          userId: who.userId,
          ip: ip,
          details: {'currentStatus': status.name},
        );
        return ApiError.qrAlreadyUsed;
    }
  }

  // ---------------------------------------------------------------------------
  // 3. Phone: approve / reject
  // ---------------------------------------------------------------------------

  Map<String, Object?> decide({
    required String sessionId,
    required String ticket,
    required String decision,
    String? matchCode,
    required MobileIdentity who,
    required String ip,
  }) {
    if (!sessionIdPattern.hasMatch(sessionId)) throw ApiError.sessionNotFound;
    if (!const {'approve', 'reject', 'report'}.contains(decision)) {
      throw ApiError.badRequest;
    }
    var row = _load(sessionId);
    if (row == null) throw ApiError.sessionNotFound;
    row = _expireIfDue(row);
    var status = SessionStatus.parse(row['status'] as String);

    if (status == SessionStatus.pending) throw ApiError.notScanned;

    // The session is bound to the exact app login (token) that scanned it.
    final owner = row['mobile_token_hash'] as String?;
    if (owner == null || !constantTimeEquals(owner, who.tokenHash)) {
      _audit.record(
        'qr.decision_wrong_owner',
        severity: Severity.critical,
        sessionId: sessionId,
        userId: who.userId,
        ip: ip,
      );
      throw ApiError.notSessionOwner;
    }

    switch (status) {
      case SessionStatus.approved:
      case SessionStatus.consumed:
      case SessionStatus.rejected:
        _audit.record(
          'qr.double_decision',
          severity: Severity.warning,
          sessionId: sessionId,
          userId: who.userId,
          ip: ip,
          details: {'currentStatus': status.name, 'attempted': decision},
        );
        throw ApiError.decisionAlreadyMade.withExtra({'status': status.name});
      case SessionStatus.expired:
        throw ApiError.sessionExpired;
      case SessionStatus.cancelled:
        throw ApiError.sessionCancelled;
      case SessionStatus.pending:
      case SessionStatus.scanned:
        break;
    }

    final ticketHash = row['ticket_hash'] as String?;
    if (!tokenPattern.hasMatch(ticket) ||
        ticketHash == null ||
        !constantTimeEquals(sha256Hex(ticket), ticketHash)) {
      _audit.record(
        'qr.invalid_ticket',
        severity: Severity.critical,
        sessionId: sessionId,
        userId: who.userId,
        ip: ip,
      );
      throw ApiError.invalidTicket;
    }

    final now = _clock.nowMs();
    String newStatus;
    String? reason;
    ApiError? errorAfterUpdate;
    if (decision == 'approve') {
      final expected = row['match_code'] as String;
      if (matchCode == null || !constantTimeEquals(matchCode, expected)) {
        newStatus = SessionStatus.rejected.name;
        reason = 'match_code_mismatch';
        errorAfterUpdate = ApiError.matchCodeMismatch;
      } else {
        newStatus = SessionStatus.approved.name;
      }
    } else {
      newStatus = SessionStatus.rejected.name;
      reason = decision == 'report' ? 'reported_not_me' : 'user_rejected';
    }

    // Compare-and-set: only succeeds if the session is STILL scanned by this
    // phone with this ticket and has not expired. The ticket is erased in the
    // same statement, so the decision can never be applied twice.
    final newExpiry = newStatus == SessionStatus.approved.name
        ? now + _config.redeemWindow.inMilliseconds
        : row['expires_at'] as int;
    _db.execute(
      'UPDATE qr_sessions SET status = ?, decided_at = ?, reason = ?, '
      'ticket_hash = NULL, expires_at = ?, closed_at = ? '
      "WHERE id = ? AND status = 'scanned' AND ticket_hash = ? "
      'AND mobile_token_hash = ? AND expires_at > ?',
      [
        newStatus,
        now,
        reason,
        newExpiry,
        newStatus == SessionStatus.rejected.name ? now : null,
        sessionId,
        ticketHash,
        who.tokenHash,
        now,
      ],
    );
    if (_db.updatedRows != 1) {
      final current = _expireIfDue(_load(sessionId)!);
      status = SessionStatus.parse(current['status'] as String);
      _audit.record(
        'qr.double_decision',
        severity: Severity.warning,
        sessionId: sessionId,
        userId: who.userId,
        ip: ip,
        details: {'currentStatus': status.name, 'attempted': decision},
      );
      if (status == SessionStatus.expired) throw ApiError.sessionExpired;
      if (status == SessionStatus.cancelled) throw ApiError.sessionCancelled;
      throw ApiError.decisionAlreadyMade.withExtra({'status': status.name});
    }

    final event = switch (reason) {
      null => 'qr.approved',
      'match_code_mismatch' => 'qr.match_code_mismatch',
      'reported_not_me' => 'qr.reported_suspicious',
      _ => 'qr.rejected',
    };
    _audit.record(
      event,
      severity: reason == null || reason == 'user_rejected'
          ? Severity.info
          : Severity.critical,
      sessionId: sessionId,
      userId: who.userId,
      ip: ip,
    );
    _events.publish(sessionId, newStatus);
    if (errorAfterUpdate != null) throw errorAfterUpdate;
    return {'sessionId': sessionId, 'status': newStatus, 'reason': reason};
  }

  // ---------------------------------------------------------------------------
  // 4. Browser: observe, redeem, cancel
  // ---------------------------------------------------------------------------

  /// Returns the state visible to the browser that owns [browserToken].
  Map<String, Object?> browserStatus(String sessionId, String? browserToken) {
    final row = _expireIfDue(_requireBrowser(sessionId, browserToken));
    return _browserView(row);
  }

  Map<String, Object?> _browserView(Row row) {
    final now = _clock.nowMs();
    final status = SessionStatus.parse(row['status'] as String);
    final expiresAt = row['expires_at'] as int;
    final scannedBy =
        status == SessionStatus.scanned ||
        status == SessionStatus.approved ||
        status == SessionStatus.consumed;
    return {
      'sessionId': row['id'],
      'status': status.name,
      'reason': row['reason'],
      'expiresAt': _iso(expiresAt),
      'serverTime': _iso(now),
      'remainingSeconds': status.isTerminal
          ? 0
          : ((expiresAt - now) / 1000).floor().clamp(0, 1 << 31),
      if (scannedBy) ...{
        'matchCode': row['match_code'],
        'deviceName': row['device_name'],
        'scannedBy': _maskUsername(row['user_id'] as int?),
      },
    };
  }

  /// Exchanges an approved session for a browser login (once).
  RedeemResult redeem({
    required String sessionId,
    required String? browserToken,
    required String ip,
    String? userAgent,
  }) {
    final row = _expireIfDue(_requireBrowser(sessionId, browserToken));
    final status = SessionStatus.parse(row['status'] as String);
    switch (status) {
      case SessionStatus.approved:
        break;
      case SessionStatus.consumed:
        _audit.record(
          'qr.redeem_replay',
          severity: Severity.critical,
          sessionId: sessionId,
          ip: ip,
        );
        throw ApiError.alreadyRedeemed;
      case SessionStatus.expired:
        throw ApiError.sessionExpired;
      case SessionStatus.cancelled:
        throw ApiError.sessionCancelled;
      default:
        throw ApiError.notApproved.withExtra({'status': status.name});
    }

    final now = _clock.nowMs();
    final webToken = secureToken(32);
    final webExpires = now + _config.webSessionTtl.inMilliseconds;
    _db.execute('BEGIN IMMEDIATE');
    try {
      _db.execute(
        "UPDATE qr_sessions SET status = 'consumed', consumed_at = ?, closed_at = ? "
        "WHERE id = ? AND status = 'approved' AND browser_token_hash = ? AND expires_at > ?",
        [now, now, sessionId, row['browser_token_hash'], now],
      );
      if (_db.updatedRows != 1) {
        _db.execute('ROLLBACK');
        _audit.record(
          'qr.redeem_replay',
          severity: Severity.critical,
          sessionId: sessionId,
          ip: ip,
        );
        throw ApiError.alreadyRedeemed;
      }
      _db.execute(
        'INSERT INTO web_sessions (token_hash, user_id, qr_session_id, created_at, '
        'expires_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?)',
        [
          sha256Hex(webToken),
          row['user_id'],
          sessionId,
          now,
          webExpires,
          ip,
          userAgent == null || userAgent.length <= 300
              ? userAgent
              : userAgent.substring(0, 300),
        ],
      );
      _db.execute('COMMIT');
    } on ApiError {
      rethrow;
    } catch (_) {
      if (!_db.autocommit) _db.execute('ROLLBACK');
      rethrow;
    }

    _audit.record(
      'web.login_success',
      sessionId: sessionId,
      userId: row['user_id'] as int?,
      ip: ip,
      details: {'method': 'qr', 'approvedBy': row['device_name']},
    );
    _events.publish(sessionId, SessionStatus.consumed.name);
    return RedeemResult(webToken, {
      'status': SessionStatus.consumed.name,
      'expiresAt': _iso(webExpires),
    });
  }

  /// Called when the page is closed or the user starts over.
  Map<String, Object?> cancel({
    required String sessionId,
    required String? browserToken,
    required String ip,
  }) {
    final row = _requireBrowser(sessionId, browserToken);
    final now = _clock.nowMs();
    _db.execute(
      "UPDATE qr_sessions SET status = 'cancelled', closed_at = ?, reason = 'browser_closed', "
      "ticket_hash = NULL WHERE id = ? AND status IN ('pending','scanned')",
      [now, sessionId],
    );
    if (_db.updatedRows == 1) {
      _audit.record('qr.cancelled_by_browser', sessionId: sessionId, ip: ip);
      _events.publish(sessionId, SessionStatus.cancelled.name);
    }
    return _browserView(_load(row['id'] as String)!);
  }

  // ---------------------------------------------------------------------------
  // Expiry, history, statistics
  // ---------------------------------------------------------------------------

  /// Expires every active session whose deadline has passed. Runs every second
  /// from a timer, and lazily on every access ([_expireIfDue]).
  List<String> expireDue() {
    final now = _clock.nowMs();
    final rows = _db.select(
      "UPDATE qr_sessions SET status = 'expired', closed_at = ?, ticket_hash = NULL, "
      "reason = CASE status WHEN 'approved' THEN 'not_redeemed' ELSE 'timeout' END "
      "WHERE status IN ('pending','scanned','approved') AND expires_at <= ? "
      'RETURNING id, user_id',
      [now, now],
    );
    for (final r in rows) {
      final id = r['id'] as String;
      _audit.record('qr.expired', sessionId: id, userId: r['user_id'] as int?);
      _events.publish(id, SessionStatus.expired.name);
    }
    return [for (final r in rows) r['id'] as String];
  }

  Row _expireIfDue(Row row) {
    final status = SessionStatus.parse(row['status'] as String);
    if (status.isTerminal || (row['expires_at'] as int) > _clock.nowMs()) {
      return row;
    }
    expireDue();
    return _load(row['id'] as String)!;
  }

  List<Map<String, Object?>> history(int userId, {int limit = 50}) {
    final rows = _db.select(
      'SELECT id, status, reason, browser_name, browser_os, browser_ip, origin, '
      'device_name, created_at, scanned_at, decided_at, consumed_at '
      'FROM qr_sessions WHERE user_id = ? ORDER BY scanned_at DESC LIMIT ?',
      [userId, limit.clamp(1, 200)],
    );
    return [
      for (final r in rows)
        {
          'id': r['id'],
          'status': r['status'],
          'reason': r['reason'],
          'browser': r['browser_name'],
          'os': r['browser_os'],
          'ip': r['browser_ip'],
          'origin': r['origin'],
          'deviceName': r['device_name'],
          'createdAt': _isoOrNull(r['created_at']),
          'scannedAt': _isoOrNull(r['scanned_at']),
          'decidedAt': _isoOrNull(r['decided_at']),
          'consumedAt': _isoOrNull(r['consumed_at']),
        },
    ];
  }

  Map<String, Object?> sessionInfoForWeb(String sessionId) {
    final r = _load(sessionId)!;
    return {
      'method': 'qr',
      'approvedByDevice': r['device_name'],
      'approvedAt': _isoOrNull(r['decided_at']),
      'browser': r['browser_name'],
      'os': r['browser_os'],
      'ip': r['browser_ip'],
    };
  }

  Map<String, int> countsByStatus() {
    final rows = _db.select(
      'SELECT status, COUNT(*) AS c FROM qr_sessions GROUP BY status',
    );
    return {for (final r in rows) r['status'] as String: r['c'] as int};
  }

  // ---------------------------------------------------------------------------

  Row? _load(String id) {
    final rows = _db.select('SELECT * FROM qr_sessions WHERE id = ?', [id]);
    return rows.isEmpty ? null : rows.first;
  }

  Row _requireBrowser(String sessionId, String? browserToken) {
    if (!sessionIdPattern.hasMatch(sessionId)) throw ApiError.sessionNotFound;
    final row = _load(sessionId);
    if (row == null) throw ApiError.sessionNotFound;
    if (browserToken == null ||
        !tokenPattern.hasMatch(browserToken) ||
        !constantTimeEquals(
          sha256Hex(browserToken),
          row['browser_token_hash'] as String,
        )) {
      _audit.record(
        'qr.invalid_browser_token',
        severity: Severity.critical,
        sessionId: sessionId,
      );
      throw ApiError.forbiddenBrowser;
    }
    return row;
  }

  String? _maskUsername(int? userId) {
    if (userId == null) return null;
    final rows = _db.select('SELECT username FROM users WHERE id = ?', [userId]);
    if (rows.isEmpty) return null;
    final u = rows.first['username'] as String;
    if (u.length <= 2) return '${u[0]}*';
    return '${u.substring(0, 2)}${'*' * (u.length - 3)}${u[u.length - 1]}';
  }

  static String _iso(int ms) =>
      DateTime.fromMillisecondsSinceEpoch(ms, isUtc: true).toIso8601String();

  static String? _isoOrNull(Object? ms) => ms == null ? null : _iso(ms as int);
}
