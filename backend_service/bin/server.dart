import 'dart:io';

import 'package:qr_login_backend/qr_login_backend.dart';

/// Entry point:
///   dart run bin/server.dart [--port=8090] [--host=0.0.0.0]
///        [--db=data/qr_login.db] [--web-root=../web_demo] [--qr-ttl=90]
///        [--tls-cert=cert.pem --tls-key=key.pem] [--admin-key=...]
///        [--tunnel=auto|cloudflared|ssh|off] [--public-url=https://...]
///
/// By default the server also opens a public HTTPS tunnel (`--tunnel=auto`)
/// so phones on ANY network — mobile data included — can reach it.
Future<void> main(List<String> args) async {
  final config = ServerConfig.from(args, Platform.environment, defaultTunnel: 'auto');
  final lan = await QrLoginServer.detectLanUrls(config.port, https: config.https);
  final app = QrLoginServer(config: config, lanUrls: lan, refreshLanUrls: true);
  final server = await app.start();

  final scheme = config.https ? 'https' : 'http';
  final apk = config.apkPath != null && File(config.apkPath!).existsSync();
  stdout.writeln('''
==================================================================
  QR Login Backend - Project 06
==================================================================
  Server ID : ${app.serverId}   (the app recognises this server on any network)
  Listening : $scheme://${server.address.host}:${server.port}
  Web demo  : $scheme://localhost:${server.port}/  ${config.webRoot == null ? '(disabled)' : '(${config.webRoot})'}
  Phone URL : ${lan.isEmpty ? '(no LAN address found)' : lan.join('  |  ')}
  Internet  : ${config.publicUrl ?? (config.tunnel == 'off' ? 'off (--tunnel=off)' : 'starting a public HTTPS tunnel (${config.tunnel}) - see [INTERNET] below')}
  Emulator  : $scheme://10.0.2.2:${server.port}
  Discovery : ${app.discoveryPort == null ? 'off' : 'UDP ${app.discoveryPort} (the app finds this server automatically)'}
  App (APK) : ${apk ? '/download/app.apk on any address above' : '(not available)'}
  Database  : ${config.dbPath}
  QR TTL    : ${config.qrTtl.inSeconds}s   HTTPS: ${config.https ? 'ON' : 'OFF (demo only – use TLS in production)'}
  Demo users: hussein / Hussein@2026    demo / Demo@2026
  Admin key : ${app.adminKey}   (security monitor: /monitor.html)
''');

  Future<void> shutdown(ProcessSignal s) async {
    stdout.writeln('Shutting down...');
    await app.close();
    exit(0);
  }

  ProcessSignal.sigint.watch().listen(shutdown);
  if (!Platform.isWindows) ProcessSignal.sigterm.watch().listen(shutdown);
}
