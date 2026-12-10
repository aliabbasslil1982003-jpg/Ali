import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:qr_login_backend/qr_login_backend.dart';

/// Starts a real server on an ephemeral port with an in-memory database and a
/// controllable clock, and offers helpers that play the role of the browser
/// and of the mobile app.
class Harness {
  Harness._(this.app, this.server, this.clock);

  final QrLoginServer app;
  final HttpServer server;
  final FakeClock clock;
  final client = http.Client();

  static Future<Harness> start({
    double rateLimitScale = 100,
    Duration qrTtl = const Duration(seconds: 90),
    String? publicUrl,
    String tunnel = 'off',
    String? apkPath,
    bool trustProxy = false,
  }) async {
    final clock = FakeClock(DateTime.now().toUtc());
    final app = QrLoginServer(
      config: ServerConfig(
        host: '127.0.0.1',
        port: 0,
        dbPath: ':memory:',
        pbkdf2Iterations: 1000,
        rateLimitScale: rateLimitScale,
        qrTtl: qrTtl,
        quiet: true,
        adminKey: 'test-admin-key',
        publicUrl: publicUrl,
        tunnel: tunnel,
        apkPath: apkPath,
        trustProxy: trustProxy,
      ),
      clock: clock,
    );
    final server = await app.start();
    return Harness._(app, server, clock);
  }

  Uri uri(String path) => Uri.parse('http://127.0.0.1:${server.port}$path');

  Future<void> close() async {
    client.close();
    await app.close();
  }

  // ---- Browser role --------------------------------------------------------

  Future<CreatedSession> createSession({String? userAgent}) async {
    final res = await client.post(
      uri('/api/v1/qr/sessions'),
      headers: {
        'user-agent':
            userAgent ??
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                '(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36',
      },
    );
    if (res.statusCode != 201) {
      throw StateError('create failed ${res.statusCode} ${res.body}');
    }
    return CreatedSession(jsonDecode(res.body) as Map<String, dynamic>);
  }

  Future<http.Response> browserStatus(String id, String token) => client.get(
    uri('/api/v1/qr/sessions/$id/status'),
    headers: {'x-browser-token': token},
  );

  Future<http.Response> redeem(String id, String token) => client.post(
    uri('/api/v1/qr/sessions/$id/redeem'),
    headers: {'x-browser-token': token},
  );

  Future<http.Response> cancel(String id, String token) => client.post(
    uri('/api/v1/qr/sessions/$id/cancel'),
    headers: {'x-browser-token': token},
  );

  // ---- Mobile role -----------------------------------------------------------

  Future<String> login([
    String username = 'hussein',
    String password = 'Hussein@2026',
    String device = 'Pixel Test',
  ]) async {
    final res = await loginRaw(username, password, device);
    if (res.statusCode != 200) {
      throw StateError('login failed ${res.statusCode} ${res.body}');
    }
    return (jsonDecode(res.body) as Map<String, dynamic>)['accessToken'] as String;
  }

  Future<http.Response> loginRaw(String username, String password, [String device = 'Pixel Test']) =>
      client.post(
        uri('/api/v1/mobile/login'),
        headers: {'content-type': 'application/json'},
        body: jsonEncode({
          'username': username,
          'password': password,
          'deviceName': device,
        }),
      );

  Future<http.Response> scan(String token, String payload) => client.post(
    uri('/api/v1/mobile/qr/scan'),
    headers: {
      'content-type': 'application/json',
      'authorization': 'Bearer $token',
    },
    body: jsonEncode({'qrPayload': payload}),
  );

  Future<http.Response> decide(
    String token,
    String sessionId,
    String ticket,
    String decision, {
    String? matchCode,
  }) => client.post(
    uri('/api/v1/mobile/qr/sessions/$sessionId/decision'),
    headers: {
      'content-type': 'application/json',
      'authorization': 'Bearer $token',
    },
    body: jsonEncode({
      'ticket': ticket,
      'decision': decision,
      'matchCode': ?matchCode,
    }),
  );

  /// The phone does not know the correct number — in the tests we read it
  /// from the browser's view, exactly like the user reads it on the screen.
  Future<String> matchCodeShownInBrowser(String id, String token) async {
    final res = await browserStatus(id, token);
    return (jsonDecode(res.body) as Map<String, dynamic>)['matchCode'] as String;
  }

  int webSessionsFor(String qrSessionId) =>
      app.db
              .select(
                'SELECT COUNT(*) AS c FROM web_sessions WHERE qr_session_id = ?',
                [qrSessionId],
              )
              .first['c']
          as int;
}

/// Typed view of the "create session" response.
class CreatedSession {
  CreatedSession(this.raw);

  final Map<String, dynamic> raw;

  String get id => raw['sessionId'] as String;
  String get token => raw['browserToken'] as String;
  String get payload => raw['qrPayload'] as String;
  Object? operator [](String key) => raw[key];
}

Map<String, dynamic> body(http.Response r) =>
    jsonDecode(r.body) as Map<String, dynamic>;

String errorCode(http.Response r) =>
    (body(r)['error'] as Map<String, dynamic>)['code'] as String;
