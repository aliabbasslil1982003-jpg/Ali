import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:qr_login_backend/qr_login_backend.dart';
import 'package:test/test.dart';

import 'support/harness.dart';

/// "Any network" support: stable server identity, the address hint in the QR,
/// and the challenge–response the app uses before trusting a new address.
void main() {
  late Harness h;
  setUp(() async => h = await Harness.start());
  tearDown(() async => h.close());

  Future<http.Response> proof(String tokenRef, String challenge) => h.client.post(
    h.uri('/api/v1/mobile/server-proof'),
    headers: {'content-type': 'application/json'},
    body: jsonEncode({'tokenRef': tokenRef, 'challenge': challenge}),
  );

  test('/health and login expose the stable server id', () async {
    final health = body(await h.client.get(h.uri('/api/v1/health')));
    expect(health['serverId'], h.app.serverId);
    expect(h.app.serverId, matches(RegExp(r'^[A-Za-z0-9_-]{12}$')));
    final login = body(await h.loginRaw('hussein', 'Hussein@2026'));
    expect(login['serverId'], h.app.serverId);
  });

  test('server id survives a restart (same database file)', () async {
    final dir = await Directory.systemTemp.createTemp('qr_id_');
    final path = '${dir.path}${Platform.pathSeparator}id.db';
    ServerConfig cfg() => ServerConfig(dbPath: path, pbkdf2Iterations: 1000, quiet: true);
    final a = QrLoginServer(config: cfg());
    final id = a.serverId;
    await a.close();
    final b = QrLoginServer(config: cfg());
    expect(b.serverId, id);
    await b.close();
    await dir.delete(recursive: true);
  });

  test('genuine server answers the challenge with a verifiable HMAC', () async {
    final token = await h.login();
    // Exactly what the phone computes: it never sends the token itself.
    final tokenHash = sha256Hex(token);
    final tokenRef = sha256Hex(tokenHash);
    final challenge = secureToken(32);
    final r = await proof(tokenRef, challenge);
    expect(r.statusCode, 200, reason: r.body);
    final b = body(r);
    expect(b['serverId'], h.app.serverId);
    expect(b['proof'], hmacSha256Hex(tokenHash, serverProofMessage(h.app.serverId, challenge)));
    expect(r.body, isNot(contains(token)));
    expect(r.body, isNot(contains(tokenHash)));
  });

  test('a different challenge gives a different proof (no replay)', () async {
    final tokenRef = sha256Hex(sha256Hex(await h.login()));
    final p1 = body(await proof(tokenRef, secureToken(32)))['proof'];
    final p2 = body(await proof(tokenRef, secureToken(32)))['proof'];
    expect(p1, isNot(p2));
  });

  test('unknown, revoked or malformed references are refused', () async {
    expect((await proof(sha256Hex('nope'), secureToken(32))).statusCode, 401);
    expect((await proof('not-hex', secureToken(32))).statusCode, 400);
    final token = await h.login();
    await h.client.post(h.uri('/api/v1/mobile/logout'), headers: {'authorization': 'Bearer $token'});
    expect((await proof(sha256Hex(sha256Hex(token)), secureToken(32))).statusCode, 401);
  });

  test('QR v1 payloads are still accepted when scanning', () async {
    final s = await h.createSession();
    final parts = s.payload.split('|');
    final v1 = 'QRL1.${parts[3]}.${parts[4]}';
    final phone = await h.login();
    expect((await h.scan(phone, v1)).statusCode, 200);
  });

  test('QR address: page opened through a LAN name keeps that name', () async {
    final r = await h.client.post(
      h.uri('/api/v1/qr/sessions'),
      headers: {'host': '192.168.50.7:8090'},
    );
    final payload = body(r)['qrPayload'] as String;
    expect(payload.split('|')[1], 'http://192.168.50.7:8090');
  });

  test('QR address: page opened as localhost uses the LAN address', () async {
    final app = QrLoginServer(
      config: const ServerConfig(host: '127.0.0.1', port: 0, dbPath: ':memory:', pbkdf2Iterations: 1000, quiet: true),
      lanUrls: const ['http://10.20.30.40:8090'],
    );
    final server = await app.start();
    final r = await http.post(
      Uri.parse('http://127.0.0.1:${server.port}/api/v1/qr/sessions'),
      headers: {'host': 'localhost:${server.port}'},
    );
    expect((jsonDecode(r.body) as Map)['qrPayload'].toString().split('|')[1], 'http://10.20.30.40:8090');
    await app.close();
  });

  test('legacy tokens get a reference on upgrade (migration backfill)', () async {
    final dir = await Directory.systemTemp.createTemp('qr_mig_');
    final path = '${dir.path}${Platform.pathSeparator}m.db';
    final a = QrLoginServer(config: ServerConfig(dbPath: path, pbkdf2Iterations: 1000, quiet: true));
    a.db.execute(
      'INSERT INTO mobile_tokens (token_hash, user_id, device_name, created_at, expires_at) VALUES (?, 1, ?, 0, 9999999999999)',
      [sha256Hex('legacy'), 'old phone'],
    );
    await a.close();
    final b = QrLoginServer(config: ServerConfig(dbPath: path, pbkdf2Iterations: 1000, quiet: true));
    final ref = b.db.select("SELECT token_ref FROM mobile_tokens WHERE device_name = 'old phone'").first['token_ref'];
    expect(ref, sha256Hex(sha256Hex('legacy')));
    await b.close();
    await dir.delete(recursive: true);
  });
}
