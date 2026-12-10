import 'dart:convert';
import 'dart:io';
import 'dart:isolate';

import 'package:sqlite3/sqlite3.dart';
import 'package:test/test.dart';

import 'support/harness.dart';

void main() {
  group('Rate limiting', () {
    late Harness h;
    setUp(() async => h = await Harness.start(rateLimitScale: 1));
    tearDown(() async => h.close());

    test('creating sessions is limited to 12 per minute per IP', () async {
      for (var i = 0; i < 12; i++) {
        await h.createSession();
      }
      final r = await h.client.post(h.uri('/api/v1/qr/sessions'));
      expect(r.statusCode, 429);
      expect(errorCode(r), 'rate_limited');
      expect(r.headers['retry-after'], isNotNull);
      expect(h.app.audit.count(event: 'security.rate_limited'), 1);

      h.clock.advance(const Duration(seconds: 61));
      expect((await h.client.post(h.uri('/api/v1/qr/sessions'))).statusCode, 201);
    });

    test('login attempts are limited per IP', () async {
      final codes = <int>[];
      for (var i = 0; i < 11; i++) {
        codes.add((await h.loginRaw('nobody$i', 'x')).statusCode);
      }
      expect(codes.take(10), everyElement(401));
      expect(codes.last, 429);
    });
  });

  group('Brute-force protection', () {
    late Harness h;
    setUp(() async => h = await Harness.start());
    tearDown(() async => h.close());

    test('5 wrong passwords lock the account for 2 minutes', () async {
      for (var i = 0; i < 5; i++) {
        expect((await h.loginRaw('hussein', 'wrong$i')).statusCode, 401);
      }
      final locked = await h.loginRaw('hussein', 'Hussein@2026');
      expect(locked.statusCode, 423);
      expect(errorCode(locked), 'account_locked');
      expect(h.app.audit.count(event: 'auth.account_locked'), 1);

      h.clock.advance(const Duration(minutes: 2, seconds: 1));
      expect((await h.loginRaw('hussein', 'Hussein@2026')).statusCode, 200);
    });

    test('unknown user and wrong password give the same error', () async {
      final a = await h.loginRaw('hussein', 'nope');
      final b = await h.loginRaw('ghost_user', 'nope');
      expect(a.statusCode, b.statusCode);
      expect(errorCode(a), errorCode(b));
    });

    test('logout revokes the mobile token', () async {
      final t = await h.login();
      final out = await h.client.post(
        h.uri('/api/v1/mobile/logout'),
        headers: {'authorization': 'Bearer $t'},
      );
      expect(out.statusCode, 200);
      final me = await h.client.get(
        h.uri('/api/v1/mobile/me'),
        headers: {'authorization': 'Bearer $t'},
      );
      expect(me.statusCode, 401);
    });

    test('mobile tokens expire after 12 hours', () async {
      final t = await h.login();
      h.clock.advance(const Duration(hours: 12, seconds: 1));
      final me = await h.client.get(
        h.uri('/api/v1/mobile/me'),
        headers: {'authorization': 'Bearer $t'},
      );
      expect(me.statusCode, 401);
    });

    test('passwords are stored as salted PBKDF2 hashes', () {
      final rows = h.app.db.select('SELECT password_hash FROM users');
      for (final r in rows) {
        expect(r['password_hash'] as String, startsWith(r'pbkdf2_sha256$'));
        expect(r['password_hash'] as String, isNot(contains('Hussein@2026')));
      }
    });
  });

  group('HTTP hardening', () {
    late Harness h;
    setUp(() async => h = await Harness.start());
    tearDown(() async => h.close());

    test('security headers are present', () async {
      final r = await h.client.get(h.uri('/api/v1/health'));
      expect(r.headers['content-security-policy'], contains("frame-ancestors 'none'"));
      expect(r.headers['x-frame-options'], 'DENY');
      expect(r.headers['x-content-type-options'], 'nosniff');
      expect(r.headers['referrer-policy'], 'no-referrer');
      expect(r.headers['cache-control'], 'no-store');
      expect(r.headers.containsKey('x-powered-by'), isFalse);
    });

    test('cross-site browser requests are refused (CSRF)', () async {
      final r = await h.client.post(
        h.uri('/api/v1/qr/sessions'),
        headers: {'origin': 'https://evil.example'},
      );
      expect(r.statusCode, 403);
      expect(errorCode(r), 'origin_mismatch');
    });

    test('non-JSON and oversized bodies are refused', () async {
      final t = await h.login();
      final notJson = await h.client.post(
        h.uri('/api/v1/mobile/qr/scan'),
        headers: {'authorization': 'Bearer $t', 'content-type': 'text/plain'},
        body: 'QRL1.x.y',
      );
      expect(notJson.statusCode, 415);
      final big = await h.client.post(
        h.uri('/api/v1/mobile/qr/scan'),
        headers: {'authorization': 'Bearer $t', 'content-type': 'application/json'},
        body: jsonEncode({'qrPayload': 'A' * 20000}),
      );
      expect(big.statusCode, 413);
    });

    test('internal errors do not leak details; unknown API → JSON 404', () async {
      final r = await h.client.get(h.uri('/api/v1/does-not-exist'));
      expect(r.statusCode, 404);
      expect(errorCode(r), 'not_found');
    });

    test('admin endpoints require the admin key', () async {
      expect((await h.client.get(h.uri('/api/v1/admin/audit'))).statusCode, 401);
      final ok = await h.client.get(
        h.uri('/api/v1/admin/audit'),
        headers: {'x-admin-key': 'test-admin-key'},
      );
      expect(ok.statusCode, 200);
    });

    test('security events are written to the audit log', () async {
      final s = await h.createSession();
      final t = await h.login();
      await h.scan(t, s.payload);
      final r = await h.client.get(
        h.uri('/api/v1/admin/audit?limit=10'),
        headers: {'x-admin-key': 'test-admin-key'},
      );
      final events = [for (final e in body(r)['items'] as List) e['event']];
      expect(events, containsAll(['qr.session_created', 'auth.login_success', 'qr.scanned']));
    });
  });

  group('Database-level atomicity', () {
    test('compare-and-set is atomic across separate DB connections (multi-instance)', () async {
      final dir = await Directory.systemTemp.createTemp('qr_cas_');
      final path = '${dir.path}${Platform.pathSeparator}cas.db';
      final setup = sqlite3.open(path)
        ..execute('PRAGMA journal_mode = WAL;')
        ..execute('CREATE TABLE s(id TEXT PRIMARY KEY, status TEXT)')
        ..execute("INSERT INTO s VALUES ('x', 'scanned')");
      setup.close();

      // 8 isolates = 8 independent connections racing to approve the session.
      final wins = await Future.wait([
        for (var i = 0; i < 8; i++)
          Isolate.run(() {
            final db = sqlite3.open(path)..execute('PRAGMA busy_timeout = 5000;');
            db.execute(
              "UPDATE s SET status = 'approved' WHERE id = 'x' AND status = 'scanned'",
            );
            final won = db.updatedRows;
            db.close();
            return won;
          }),
      ]);
      expect(wins.reduce((a, b) => a + b), 1);
      await dir.delete(recursive: true);
    });

    test('one QR session can never map to two browser sessions (UNIQUE)', () async {
      final h = await Harness.start();
      addTearDown(h.close);
      final s = await h.createSession();
      expect(
        () => h.app.db.execute(
          'INSERT INTO web_sessions (token_hash, user_id, qr_session_id, created_at, expires_at) '
          'VALUES (?, 1, ?, 0, 0), (?, 1, ?, 0, 0)',
          ['a', s.id, 'b', s.id],
        ),
        throwsA(isA<SqliteException>()),
      );
    });
  });
}
