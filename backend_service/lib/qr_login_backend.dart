/// QR Login backend – Project 06.
///
/// Composition root that wires the database, services, HTTP API, static web
/// demo and the background expiry sweeper together.
library;

import 'dart:async';
import 'dart:io';

import 'package:shelf/shelf.dart';
import 'package:shelf/shelf_io.dart' as shelf_io;
import 'package:shelf_static/shelf_static.dart';
import 'package:sqlite3/sqlite3.dart';

import 'src/core/clock.dart';
import 'src/core/config.dart';
import 'src/data/database.dart';
import 'src/http/api.dart';
import 'src/http/http_utils.dart';
import 'src/http/middleware.dart';
import 'src/security/crypto_utils.dart';
import 'src/security/rate_limiter.dart';
import 'src/services/audit_log.dart';
import 'src/services/auth_service.dart';
import 'src/services/discovery.dart';
import 'src/services/event_hub.dart';
import 'src/services/qr_session_service.dart';
import 'src/services/tunnel.dart';

export 'src/core/api_error.dart';
export 'src/core/clock.dart';
export 'src/core/config.dart';
export 'src/security/crypto_utils.dart';
export 'src/security/rate_limiter.dart';
export 'src/services/audit_log.dart';
export 'src/services/auth_service.dart';
export 'src/services/discovery.dart';
export 'src/services/qr_session_service.dart';
export 'src/services/qr_svg.dart';
export 'src/services/tunnel.dart';
export 'src/services/user_agent.dart';

class QrLoginServer {
  QrLoginServer({
    required this.config,
    Clock? clock,
    List<String>? lanUrls,
    this.refreshLanUrls = false,
  }) : clock = clock ?? SystemClock(),
       _lanUrls = lanUrls ?? const [],
       _publicUrl = config.publicUrl {
    db = openDatabase(config.dbPath);
    serverId = loadServerId(db, fixed: config.serverId);
    audit = AuditLog(db, this.clock, quiet: config.quiet);
    events = SessionEventHub();
    limiters = RateLimiters(this.clock, scale: config.rateLimitScale);
    auth = AuthService(db, this.clock, config, audit, serverId: serverId);
    if (config.seedDemoUsers) auth.seedDemoUsers();
    sessions = QrSessionService(db, this.clock, config, audit, events, serverId: serverId);
    adminKey = config.adminKey ?? secureToken(18);
  }

  final ServerConfig config;
  final Clock clock;

  /// Re-detect the LAN addresses periodically (the PC may join another
  /// network while the server runs). Enabled by `bin/server.dart`.
  final bool refreshLanUrls;
  List<String> _lanUrls;
  Timer? _lanTimer;

  /// Current LAN URLs of this machine.
  List<String> get lanUrls => _lanUrls;

  /// Verified internet address (built-in tunnel or `--public-url`).
  String? _publicUrl;
  String? get publicUrl => _publicUrl;
  PublicTunnel? _tunnel;

  /// The built-in tunnel (null when disabled).
  PublicTunnel? get tunnel => _tunnel;

  /// Stable identity of this installation (stored in the database).
  late final String serverId;

  late final Database db;
  late final AuditLog audit;
  late final SessionEventHub events;
  late final RateLimiters limiters;
  late final AuthService auth;
  late final QrSessionService sessions;
  late final String adminKey;

  HttpServer? _server;
  Timer? _sweeper;

  Handler get handler {
    final api = Api(
      config: config,
      auth: auth,
      sessions: sessions,
      events: events,
      limiters: limiters,
      audit: audit,
      adminKey: adminKey,
      lanUrls: () => _lanUrls,
      serverId: serverId,
      publicUrl: () => _publicUrl,
    ).router.call;

    final webRoot = config.webRoot;
    final Handler? web = webRoot == null
        ? null
        : createStaticHandler(webRoot, defaultDocument: 'index.html');

    FutureOr<Response> route(Request req) {
      if (req.url.path == Api.apkRoute.substring(1)) return _downloadApk(req);
      if (req.url.path.startsWith('api/') || web == null) return api(req);
      return web(req);
    }

    return const Pipeline()
        .addMiddleware(
          errorAndAccessLog(quiet: config.quiet, trust: proxyTrust),
        )
        .addMiddleware(securityHeaders(https: config.https, trust: proxyTrust))
        .addMiddleware(_noCacheForHtml)
        .addHandler(route);
  }

  /// Serves the Android APK so a phone on the same Wi-Fi can install the app
  /// directly from the browser (GET/HEAD only).
  Response _downloadApk(Request req) {
    final path = config.apkPath;
    if (req.method != 'GET' && req.method != 'HEAD') {
      return Response(405, headers: {'allow': 'GET, HEAD'});
    }
    final file = path == null ? null : File(path);
    if (file == null || !file.existsSync()) {
      return Response.notFound('APK not available');
    }
    audit.record(
      'app.apk_download',
      ip: clientIpOf(req),
      details: {'bytes': file.lengthSync()},
    );
    return Response.ok(
      req.method == 'HEAD' ? null : file.openRead(),
      headers: {
        'content-type': 'application/vnd.android.package-archive',
        'content-length': '${file.lengthSync()}',
        'content-disposition': 'attachment; filename="qr_login_app.apk"',
        'cache-control': 'no-store',
      },
    );
  }

  String clientIpOf(Request req) => clientIp(req, proxyTrust);

  ProxyTrust get proxyTrust => ProxyTrust(
    trustProxy: config.trustProxy,
    trustLoopback: config.trustLoopbackProxy,
  );

  static Handler _noCacheForHtml(Handler inner) => (Request req) async {
    final res = await inner(req);
    if (req.url.path.startsWith('api/')) return res;
    return res.change(headers: {'cache-control': 'no-cache'});
  };

  /// Starts the HTTP(S) server and the expiry sweeper.
  Future<HttpServer> start() async {
    SecurityContext? tls;
    if (config.https) {
      tls = SecurityContext()
        ..useCertificateChain(config.tlsCertPath!)
        ..usePrivateKey(config.tlsKeyPath!);
    }
    _server = await shelf_io.serve(
      handler,
      config.host,
      config.port,
      securityContext: tls,
      poweredByHeader: null,
    );
    _server!.idleTimeout = const Duration(seconds: 120);
    startSweeper();
    if (refreshLanUrls) {
      final port = _server!.port;
      _lanTimer = Timer.periodic(const Duration(seconds: 10), (_) async {
        final fresh = await detectLanUrls(port, https: config.https);
        if (fresh.join(',') != _lanUrls.join(',')) {
          if (!config.quiet) {
            stdout.writeln('[NETWORK] LAN address changed: ${fresh.isEmpty ? '(none)' : fresh.join('  |  ')}');
          }
          _lanUrls = fresh;
        }
      });
    }
    if (config.tunnel != 'off' && config.publicUrl == null) {
      final sep = Platform.pathSeparator;
      final dataDir = File(config.dbPath).parent.path;
      _tunnel = PublicTunnel(
        localPort: _server!.port,
        serverId: serverId,
        mode: config.tunnel,
        localHttps: config.https,
        knownHostsFile: config.dbPath == ':memory:' ? null : '$dataDir${sep}ssh_known_hosts',
        onChange: (url) => _publicUrl = url,
        log: config.quiet ? null : stdout.writeln,
      )..start();
    }
    if (config.discoveryPort > 0) {
      try {
        _discovery = DiscoveryResponder(
          port: config.discoveryPort,
          httpPort: _server!.port,
          https: config.https,
          lanUrls: () => _lanUrls,
          serverId: serverId,
          quiet: config.quiet,
        );
        await _discovery!.start();
      } on SocketException catch (e) {
        // Discovery is a convenience; the server works without it.
        stderr.writeln('LAN discovery disabled: $e');
        _discovery = null;
      }
    }
    return _server!;
  }

  DiscoveryResponder? _discovery;

  /// Bound UDP port of the discovery responder (null when disabled).
  int? get discoveryPort => _discovery?.boundPort;

  void startSweeper({Duration every = const Duration(seconds: 1)}) {
    _sweeper?.cancel();
    _sweeper = Timer.periodic(every, (_) => sweep());
  }

  /// Expires due sessions and frees rate-limiter memory.
  void sweep() {
    sessions.expireDue();
    limiters.prune();
  }

  Future<void> close() async {
    _sweeper?.cancel();
    _lanTimer?.cancel();
    _discovery?.close();
    await _tunnel?.close();
    await _server?.close(force: true);
    db.close();
  }

  /// IPv4 addresses of this machine that a phone on the same Wi-Fi can use.
  static Future<List<String>> detectLanUrls(int port, {bool https = false}) async {
    final scheme = https ? 'https' : 'http';
    try {
      final ifaces = await NetworkInterface.list(type: InternetAddressType.IPv4);
      final found = <({String url, int rank})>[];
      for (final i in ifaces) {
        // Virtual adapters (Hyper-V, WSL, VirtualBox, VMware) are not
        // reachable from a phone: list them last.
        final virtual = RegExp(
          r'vEthernet|WSL|Hyper-V|VirtualBox|VMware|Docker',
          caseSensitive: false,
        ).hasMatch(i.name);
        for (final a in i.addresses) {
          if (a.isLoopback || a.isLinkLocal) continue;
          final ip = a.address;
          var rank = virtual ? 3 : 0;
          if (!virtual && !(ip.startsWith('192.168.') || ip.startsWith('10.'))) rank = 1;
          found.add((url: '$scheme://$ip:$port', rank: rank));
        }
      }
      found.sort((a, b) => a.rank.compareTo(b.rank));
      return [for (final f in found) f.url];
    } catch (_) {
      return const [];
    }
  }
}
