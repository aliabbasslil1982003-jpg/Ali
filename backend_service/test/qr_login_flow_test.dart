import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:qr_login_backend/qr_login_backend.dart';
import 'package:test/test.dart';

import 'support/harness.dart';

void main() {
  late Harness h;

  setUp(() async => h = await Harness.start());
  tearDown(() async => h.close());

  /// browser creates -> phone scans -> returns everything needed next.
  Future<
    ({
      String id,
      String browserToken,
      String payload,
      String phone,
      String ticket,
      List<String> options,
    })
  >
  scanned({String user = 'hussein', String pass = 'Hussein@2026'}) async {
    final s = await h.createSession();
    final phone = await h.login(user, pass);
    final res = await h.scan(phone, s.payload);
    expect(res.statusCode, 200, reason: res.body);
    final b = body(res);
    return (
      id: s.id,
      browserToken: s.token,
      payload: s.payload,
      phone: phone,
      ticket: b['ticket'] as String,
      options: (b['matchOptions'] as List).cast<String>(),
    );
  }

  group('1. Successful QR login', () {
    test('full flow: create → scan → approve → redeem → browser is logged in', () async {
      final s = await h.createSession();
      expect(s['status'], 'pending');
      expect(s['ttlSeconds'], 90);

      // Browser is waiting.
      var st = body(await h.browserStatus(s.id, s.token));
      expect(st['status'], 'pending');
      expect(st.containsKey('matchCode'), isFalse, reason: 'shown only after scan');

      // Phone logs in and scans.
      final phone = await h.login();
      final scan = await h.scan(phone, s.payload);
      expect(scan.statusCode, 200);
      final sb = body(scan);
      expect(sb['request']['browser'], 'Google Chrome 158');
      expect(sb['request']['os'], 'Windows 10/11');
      expect(sb['request']['ip'], '127.0.0.1');
      expect(sb['matchOptions'], hasLength(3));
      expect(sb['account']['displayName'], 'حسين عبد الأمير');

      // Browser now shows the number and who scanned.
      st = body(await h.browserStatus(s.id, s.token));
      expect(st['status'], 'scanned');
      expect(st['scannedBy'], 'hu****n');
      expect(st['deviceName'], 'Pixel Test');
      final code = st['matchCode'] as String;
      expect(sb['matchOptions'], contains(code));

      // Phone approves with the number the user sees on the screen.
      final d = await h.decide(phone, s.id, sb['ticket'] as String, 'approve', matchCode: code);
      expect(d.statusCode, 200, reason: d.body);
      expect(body(d)['status'], 'approved');

      // Browser redeems the approval and receives an HttpOnly cookie.
      final r = await h.redeem(s.id, s.token);
      expect(r.statusCode, 200, reason: r.body);
      final cookie = r.headers['set-cookie']!;
      expect(cookie, contains('HttpOnly'));
      expect(cookie, contains('SameSite=Strict'));

      final me = await h.client.get(
        h.uri('/api/v1/web/me'),
        headers: {'cookie': cookie.split(';').first},
      );
      expect(me.statusCode, 200);
      expect(body(me)['user']['displayName'], 'حسين عبد الأمير');
      expect(body(me)['session']['approvedByDevice'], 'Pixel Test');
      expect(h.webSessionsFor(s.id), 1);

      // History on the phone shows the consumed session.
      final hist = await h.client.get(
        h.uri('/api/v1/mobile/history'),
        headers: {'authorization': 'Bearer $phone'},
      );
      expect(body(hist)['items'][0]['status'], 'consumed');
    });

    test('QR payload carries no password, username or long-lived secret', () async {
      final s = await h.createSession();
      final payload = s.payload;
      expect(QrSessionService.payloadPattern.hasMatch(payload), isTrue);
      expect(payload, isNot(contains('hussein')));
      expect(payload, isNot(contains('Hussein@2026')));
      expect(payload, isNot(contains(s.token)),
          reason: 'the browser secret never appears in the QR');
      // v2 carries only PUBLIC routing hints: the server address and id
      // (the app verifies the server's identity before trusting them).
      final parts = payload.split('|');
      expect(parts, hasLength(5));
      expect(parts[0], 'QRL2');
      expect(parts[1], startsWith('http://'));
      expect(parts[2], h.app.serverId);
      expect(parts[3], s.id);
      // Nothing secret is stored in clear text in the database.
      final row = h.app.db.select('SELECT * FROM qr_sessions').first;
      final nonce = parts.last;
      expect(row.values, isNot(contains(nonce)));
      expect(row.values, isNot(contains(s.token)));
    });

    test('two sessions get unrelated random identifiers', () async {
      final a = await h.createSession();
      final b = await h.createSession();
      expect(a.id, isNot(b.id));
      expect(a.payload, isNot(b.payload));
    });
  });

  group('2. Rejection', () {
    test('user rejects → browser sees rejected and cannot redeem', () async {
      final s = await scanned();
      final d = await h.decide(s.phone, s.id, s.ticket, 'reject');
      expect(d.statusCode, 200);
      expect(body(d)['status'], 'rejected');

      final st = body(await h.browserStatus(s.id, s.browserToken));
      expect(st['status'], 'rejected');
      expect(st['reason'], 'user_rejected');

      final r = await h.redeem(s.id, s.browserToken);
      expect(r.statusCode, 409);
      expect(h.webSessionsFor(s.id), 0);
    });

    test('"not me" report is rejected and logged as critical', () async {
      final s = await scanned();
      final d = await h.decide(s.phone, s.id, s.ticket, 'report');
      expect(body(d)['reason'], 'reported_not_me');
      expect(h.app.audit.count(event: 'qr.reported_suspicious'), 1);
    });

    test('wrong number-matching code rejects the session', () async {
      final s = await scanned();
      final correct = await h.matchCodeShownInBrowser(s.id, s.browserToken);
      final wrong = s.options.firstWhere((o) => o != correct);
      final d = await h.decide(s.phone, s.id, s.ticket, 'approve', matchCode: wrong);
      expect(d.statusCode, 422);
      expect(errorCode(d), 'match_code_mismatch');
      final st = body(await h.browserStatus(s.id, s.browserToken));
      expect(st['status'], 'rejected');
      expect(st['reason'], 'match_code_mismatch');
      // A retry with the right code is too late.
      final retry = await h.decide(s.phone, s.id, s.ticket, 'approve', matchCode: correct);
      expect(retry.statusCode, 409);
    });
  });

  group('3. Invalid QR codes', () {
    test('random text / URL / truncated payload → invalid_qr', () async {
      final phone = await h.login();
      for (final bad in [
        'hello world',
        'https://evil.example/login',
        'QRL1.abc.def',
        'QRL1.${secureToken(16)}',
        "QRL1.${secureToken(16)}.${secureToken(32)}' OR 1=1 --",
      ]) {
        final r = await h.scan(phone, bad);
        expect(r.statusCode, 400, reason: bad);
        expect(errorCode(r), 'invalid_qr');
      }
    });

    test('well-formed but unknown session → invalid_qr', () async {
      final phone = await h.login();
      final r = await h.scan(phone, 'QRL1.${secureToken(16)}.${secureToken(32)}');
      expect(r.statusCode, 400);
      expect(errorCode(r), 'invalid_qr');
    });

    test('forged nonce for a real session → invalid_qr + critical audit', () async {
      final s = await h.createSession();
      final phone = await h.login();
      final forged = 'QRL1.${s.id}.${secureToken(32)}';
      final r = await h.scan(phone, forged);
      expect(r.statusCode, 400);
      expect(h.app.audit.count(event: 'qr.nonce_mismatch'), 1);
      // The real code still works afterwards.
      expect((await h.scan(phone, s.payload)).statusCode, 200);
    });

    test('scan without app login → 401', () async {
      final s = await h.createSession();
      final r = await h.client.post(
        h.uri('/api/v1/mobile/qr/scan'),
        headers: {'content-type': 'application/json'},
        body: jsonEncode({'qrPayload': s.payload}),
      );
      expect(r.statusCode, 401);
    });
  });

  group('4/8. Expiry', () {
    test('scanning an expired QR → 410 session_expired', () async {
      final s = await h.createSession();
      final phone = await h.login();
      h.clock.advance(const Duration(seconds: 91));
      final r = await h.scan(phone, s.payload);
      expect(r.statusCode, 410);
      expect(errorCode(r), 'session_expired');
      expect(body(await h.browserStatus(s.id, s.token))['status'], 'expired');
    });

    test('session times out while waiting for the decision', () async {
      final s = await scanned();
      final code = await h.matchCodeShownInBrowser(s.id, s.browserToken);
      h.clock.advance(const Duration(seconds: 95));
      h.app.sweep();
      final st = body(await h.browserStatus(s.id, s.browserToken));
      expect(st['status'], 'expired');
      expect(st['reason'], 'timeout');
      final d = await h.decide(s.phone, s.id, s.ticket, 'approve', matchCode: code);
      expect(d.statusCode, 410);
    });

    test('approval not redeemed within the window expires', () async {
      final s = await scanned();
      final code = await h.matchCodeShownInBrowser(s.id, s.browserToken);
      await h.decide(s.phone, s.id, s.ticket, 'approve', matchCode: code);
      h.clock.advance(const Duration(seconds: 31));
      final r = await h.redeem(s.id, s.browserToken);
      expect(r.statusCode, 410);
      expect(body(await h.browserStatus(s.id, s.browserToken))['reason'], 'not_redeemed');
    });

    test('sweeper expires pending sessions without any request', () async {
      final s = await h.createSession();
      h.clock.advance(const Duration(seconds: 90));
      final expired = h.app.sessions.expireDue();
      expect(expired, contains(s.id));
    });
  });

  group('5. Reuse of a consumed QR', () {
    test('scanning again after a successful login → qr_already_used', () async {
      final s = await scanned();
      final code = await h.matchCodeShownInBrowser(s.id, s.browserToken);
      await h.decide(s.phone, s.id, s.ticket, 'approve', matchCode: code);
      await h.redeem(s.id, s.browserToken);
      final again = await h.scan(s.phone, s.payload);
      expect(again.statusCode, 409);
      expect(errorCode(again), 'qr_already_used');
      expect(h.app.audit.count(event: 'qr.replay_attempt'), 1);
    });

    test('a second phone cannot scan a QR already claimed by the first', () async {
      final s = await scanned();
      final other = await h.login('demo', 'Demo@2026', 'Attacker phone');
      final r = await h.scan(other, s.payload);
      expect(r.statusCode, 409);
    });

    test('redeeming twice creates only one browser session', () async {
      final s = await scanned();
      final code = await h.matchCodeShownInBrowser(s.id, s.browserToken);
      await h.decide(s.phone, s.id, s.ticket, 'approve', matchCode: code);
      expect((await h.redeem(s.id, s.browserToken)).statusCode, 200);
      final second = await h.redeem(s.id, s.browserToken);
      expect(second.statusCode, 409);
      expect(errorCode(second), 'already_redeemed');
      expect(h.webSessionsFor(s.id), 1);
    });
  });

  group('6. Approving twice', () {
    test('second approval is refused and reports the current status', () async {
      final s = await scanned();
      final code = await h.matchCodeShownInBrowser(s.id, s.browserToken);
      final first = await h.decide(s.phone, s.id, s.ticket, 'approve', matchCode: code);
      expect(first.statusCode, 200);
      final second = await h.decide(s.phone, s.id, s.ticket, 'approve', matchCode: code);
      expect(second.statusCode, 409);
      expect(errorCode(second), 'decision_already_made');
      expect(body(second)['error']['status'], 'approved');
      // Reject after approve is refused too.
      final third = await h.decide(s.phone, s.id, s.ticket, 'reject');
      expect(third.statusCode, 409);
    });

    test('another account cannot decide on a session it did not scan', () async {
      final s = await scanned();
      final other = await h.login('demo', 'Demo@2026', 'Other');
      final r = await h.decide(other, s.id, s.ticket, 'approve', matchCode: '10');
      expect(r.statusCode, 403);
      expect(errorCode(r), 'not_session_owner');
    });

    test('a forged ticket is refused', () async {
      final s = await scanned();
      final code = await h.matchCodeShownInBrowser(s.id, s.browserToken);
      final r = await h.decide(s.phone, s.id, secureToken(32), 'approve', matchCode: code);
      expect(r.statusCode, 403);
      expect(errorCode(r), 'invalid_ticket');
    });
  });

  group('9. Concurrent requests', () {
    test('25 simultaneous approvals → exactly one succeeds', () async {
      final s = await scanned();
      final code = await h.matchCodeShownInBrowser(s.id, s.browserToken);
      final results = await Future.wait([
        for (var i = 0; i < 25; i++)
          h.decide(s.phone, s.id, s.ticket, 'approve', matchCode: code),
      ]);
      final ok = results.where((r) => r.statusCode == 200).length;
      final conflicts = results.where((r) => r.statusCode == 409).length;
      expect(ok, 1);
      expect(conflicts, 24);
    });

    test('approve and reject racing → only one decision is recorded', () async {
      final s = await scanned();
      final code = await h.matchCodeShownInBrowser(s.id, s.browserToken);
      final results = await Future.wait([
        for (var i = 0; i < 10; i++) ...[
          h.decide(s.phone, s.id, s.ticket, 'approve', matchCode: code),
          h.decide(s.phone, s.id, s.ticket, 'reject'),
        ],
      ]);
      expect(results.where((r) => r.statusCode == 200).length, 1);
    });

    test('10 phones scanning the same QR at once → exactly one claims it', () async {
      final s = await h.createSession();
      final phones = <String>[];
      for (var i = 0; i < 10; i++) {
        phones.add(await h.login('demo', 'Demo@2026', 'Phone $i'));
      }
      final results = await Future.wait([
        for (final p in phones) h.scan(p, s.payload),
      ]);
      expect(results.where((r) => r.statusCode == 200).length, 1);
      expect(results.where((r) => r.statusCode == 409).length, 9);
    });

    test('20 simultaneous redeems → one browser session only', () async {
      final s = await scanned();
      final code = await h.matchCodeShownInBrowser(s.id, s.browserToken);
      await h.decide(s.phone, s.id, s.ticket, 'approve', matchCode: code);
      final results = await Future.wait([
        for (var i = 0; i < 20; i++) h.redeem(s.id, s.browserToken),
      ]);
      expect(results.where((r) => r.statusCode == 200).length, 1);
      expect(h.webSessionsFor(s.id), 1);
    });

    test('many independent logins in parallel all succeed', () async {
      final sessions = await Future.wait([
        for (var i = 0; i < 15; i++) h.createSession(),
      ]);
      final phone = await h.login();
      final scans = await Future.wait([
        for (final s in sessions) h.scan(phone, s.payload),
      ]);
      expect(scans.every((r) => r.statusCode == 200), isTrue);
    });
  });

  group('10. Browser closed before approval', () {
    test('cancelled session cannot be scanned or approved', () async {
      final s = await scanned();
      final c = await h.cancel(s.id, s.browserToken);
      expect(body(c)['status'], 'cancelled');
      final code = s.options.first;
      final d = await h.decide(s.phone, s.id, s.ticket, 'approve', matchCode: code);
      expect(d.statusCode, 410);
      expect(errorCode(d), 'session_cancelled');
    });

    test('pending session cancelled before scan', () async {
      final s = await h.createSession();
      await h.cancel(s.id, s.token);
      final phone = await h.login();
      final r = await h.scan(phone, s.payload);
      expect(r.statusCode, 410);
    });
  });

  group('Browser secret binding', () {
    test('status / redeem / cancel require the browser token', () async {
      final s = await scanned();
      final code = await h.matchCodeShownInBrowser(s.id, s.browserToken);
      await h.decide(s.phone, s.id, s.ticket, 'approve', matchCode: code);
      final stolen = secureToken(32);
      expect((await h.browserStatus(s.id, stolen)).statusCode, 403);
      // Someone who photographed the QR knows the session id but cannot
      // take over the approved login.
      final r = await h.redeem(s.id, stolen);
      expect(r.statusCode, 403);
      expect(errorCode(r), 'invalid_browser_token');
      expect((await h.cancel(s.id, stolen)).statusCode, 403);
      expect((await h.redeem(s.id, s.browserToken)).statusCode, 200);
    });
  });

  group('Server-Sent Events', () {
    test('browser receives scanned → approved → consumed in real time', () async {
      final s = await h.createSession();
      final req = http.Request('GET', h.uri('/api/v1/qr/sessions/${s.id}/events'))
        ..headers['x-browser-token'] = s.token;
      final res = await h.client.send(req);
      expect(res.headers['content-type'], startsWith('text/event-stream'));
      final statuses = <String>[];
      final done = Completer<void>();
      final sub = res.stream
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .where((l) => l.startsWith('data: '))
          .listen((l) {
            final st = (jsonDecode(l.substring(6)) as Map)['status'] as String;
            statuses.add(st);
            if (st == 'consumed') done.complete();
          });

      await Future<void>.delayed(const Duration(milliseconds: 100));
      final phone = await h.login();
      final scan = body(await h.scan(phone, s.payload));
      final code = await h.matchCodeShownInBrowser(s.id, s.token);
      await h.decide(phone, s.id, scan['ticket'] as String, 'approve', matchCode: code);
      await h.redeem(s.id, s.token);
      await done.future.timeout(const Duration(seconds: 5));
      await sub.cancel();
      expect(statuses, ['pending', 'scanned', 'approved', 'consumed']);
    });

    test('events stream refuses a wrong browser token', () async {
      final s = await h.createSession();
      final r = await h.client.get(
        h.uri('/api/v1/qr/sessions/${s.id}/events'),
        headers: {'x-browser-token': secureToken(32)},
      );
      expect(r.statusCode, 403);
    });
  });

  group('7. Server unreachable (client side is tested in the Flutter app)', () {
    test('health endpoint answers', () async {
      final r = await h.client.get(h.uri('/api/v1/health'));
      expect(body(r)['status'], 'ok');
    });
  });
}
