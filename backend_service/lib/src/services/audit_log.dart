import 'dart:convert';
import 'dart:io';

import 'package:sqlite3/sqlite3.dart';

import '../core/clock.dart';

enum Severity { info, warning, critical }

/// Records basic security events both in the database (for later review) and
/// on standard output (for live monitoring during the demo).
class AuditLog {
  AuditLog(this._db, this._clock, {this.quiet = false});

  final Database _db;
  final Clock _clock;
  final bool quiet;

  void record(
    String event, {
    Severity severity = Severity.info,
    String? sessionId,
    int? userId,
    String? ip,
    Map<String, Object?>? details,
  }) {
    final ts = _clock.nowMs();
    _db.execute(
      'INSERT INTO audit_log (ts, event, severity, session_id, user_id, ip, details) '
      'VALUES (?, ?, ?, ?, ?, ?, ?)',
      [
        ts,
        event,
        severity.name,
        sessionId,
        userId,
        ip,
        details == null ? null : jsonEncode(details),
      ],
    );
    if (!quiet) {
      final icon = switch (severity) {
        Severity.info => 'INFO ',
        Severity.warning => 'WARN ',
        Severity.critical => 'ALERT',
      };
      final sid = sessionId == null ? '' : ' session=${_short(sessionId)}';
      final uid = userId == null ? '' : ' user=$userId';
      final from = ip == null ? '' : ' ip=$ip';
      final extra = details == null ? '' : ' ${jsonEncode(details)}';
      stdout.writeln(
        '[${DateTime.fromMillisecondsSinceEpoch(ts, isUtc: true).toIso8601String()}] '
        '[AUDIT $icon] $event$sid$uid$from$extra',
      );
    }
  }

  List<Map<String, Object?>> recent({int limit = 100, int? sinceId}) {
    final rows = _db.select(
      'SELECT id, ts, event, severity, session_id, user_id, ip, details '
      'FROM audit_log WHERE id > ? ORDER BY id DESC LIMIT ?',
      [sinceId ?? 0, limit.clamp(1, 500)],
    );
    return [
      for (final r in rows)
        {
          'id': r['id'],
          'time': DateTime.fromMillisecondsSinceEpoch(
            r['ts'] as int,
            isUtc: true,
          ).toIso8601String(),
          'event': r['event'],
          'severity': r['severity'],
          'sessionId': r['session_id'] == null
              ? null
              : _short(r['session_id'] as String),
          'userId': r['user_id'],
          'ip': r['ip'],
          'details': r['details'] == null
              ? null
              : jsonDecode(r['details'] as String),
        },
    ];
  }

  int count({String? event, Severity? severity}) {
    final where = <String>[];
    final args = <Object?>[];
    if (event != null) {
      where.add('event = ?');
      args.add(event);
    }
    if (severity != null) {
      where.add('severity = ?');
      args.add(severity.name);
    }
    final sql =
        'SELECT COUNT(*) AS c FROM audit_log'
        '${where.isEmpty ? '' : ' WHERE ${where.join(' AND ')}'}';
    return _db.select(sql, args).first['c'] as int;
  }

  static String _short(String id) =>
      id.length <= 8 ? id : '${id.substring(0, 8)}…';
}
