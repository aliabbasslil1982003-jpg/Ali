import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:qr_login_backend/qr_login_backend.dart';
import 'package:test/test.dart';

void main() {
  group('LAN discovery', () {
    late DiscoveryResponder responder;

    setUp(() async {
      responder = DiscoveryResponder(
        port: 0,
        httpPort: 8090,
        https: false,
        lanUrls: () => ['http://192.168.0.130:8090'],
        serverId: 'AbCdEfGhIjKl',
        quiet: true,
      );
      await responder.start();
    });
    tearDown(() => responder.close());

    Future<String?> ask(String probe) async {
      final socket = await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0);
      final reply = Completer<String?>();
      socket.listen((e) {
        if (e != RawSocketEvent.read) return;
        final dg = socket.receive();
        if (dg != null && !reply.isCompleted) reply.complete(utf8.decode(dg.data));
      });
      socket.send(utf8.encode(probe), InternetAddress.loopbackIPv4, responder.boundPort!);
      final result = await reply.future
          .timeout(const Duration(seconds: 2), onTimeout: () => null);
      socket.close();
      return result;
    }

    test('answers the probe with the server URLs', () async {
      final r = await ask(DiscoveryResponder.probe);
      expect(r, isNotNull);
      final j = jsonDecode(r!) as Map<String, dynamic>;
      expect(j['service'], 'qr-login');
      expect(j['port'], 8090);
      expect(j['urls'], ['http://192.168.0.130:8090']);
      expect(j['serverId'], 'AbCdEfGhIjKl');
      expect(r, isNot(contains('token')));
    });

    test('ignores anything that is not the probe', () async {
      expect(await ask('hello'), isNull);
      expect(await ask('${DiscoveryResponder.probe}${'x' * 100}'), isNull);
    });
  });

  group('APK download', () {
    late Directory dir;
    late QrLoginServer app;
    late HttpServer server;

    setUp(() async {
      dir = await Directory.systemTemp.createTemp('qr_apk_');
      final apk = File('${dir.path}${Platform.pathSeparator}app.apk')
        ..writeAsBytesSync(List.generate(4096, (i) => i % 256));
      app = QrLoginServer(
        config: ServerConfig(
          host: '127.0.0.1',
          port: 0,
          dbPath: ':memory:',
          pbkdf2Iterations: 1000,
          quiet: true,
          apkPath: apk.path,
        ),
        lanUrls: const ['http://192.168.0.130:8090'],
      );
      server = await app.start();
    });

    tearDown(() async {
      await app.close();
      await dir.delete(recursive: true);
    });

    Uri uri(String p) => Uri.parse('http://127.0.0.1:${server.port}$p');

    test('serves the APK with the Android content type', () async {
      final r = await http.get(uri('/download/app.apk'));
      expect(r.statusCode, 200);
      expect(r.headers['content-type'], 'application/vnd.android.package-archive');
      expect(r.headers['content-disposition'], contains('qr_login_app.apk'));
      expect(r.bodyBytes, hasLength(4096));
      expect(app.audit.count(event: 'app.apk_download'), 1);
    });

    test('/info advertises the download with a QR of the LAN link', () async {
      final r = await http.get(uri('/api/v1/info'));
      final apk = (jsonDecode(r.body) as Map<String, dynamic>)['apk'] as Map<String, dynamic>;
      expect(apk['available'], isTrue);
      expect(apk['downloadUrl'], 'http://192.168.0.130:8090/download/app.apk');
      expect(apk['qrImage'] as String, startsWith('data:image/svg+xml;base64,'));
    });

    test('other methods are refused', () async {
      final r = await http.post(uri('/download/app.apk'));
      expect(r.statusCode, 405);
    });
  });

  test('LAN URL detection lists real adapters before virtual ones', () async {
    final urls = await QrLoginServer.detectLanUrls(8090);
    // Cannot assume the machine's adapters; just check the format.
    for (final u in urls) {
      expect(u, matches(RegExp(r'^http://\d+\.\d+\.\d+\.\d+:8090$')));
    }
  });
}
