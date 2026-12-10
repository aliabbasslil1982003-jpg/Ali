import 'dart:io';

/// Server configuration. Values come from command line flags
/// (`--port=8090`) first, then environment variables (`QR_PORT=8090`), then
/// defaults suitable for a local demo.
class ServerConfig {
  const ServerConfig({
    this.host = '0.0.0.0',
    this.port = 8090,
    this.dbPath = 'data/qr_login.db',
    this.webRoot,
    this.qrTtl = const Duration(seconds: 90),
    this.redeemWindow = const Duration(seconds: 30),
    this.mobileTokenTtl = const Duration(hours: 12),
    this.webSessionTtl = const Duration(hours: 1),
    this.pbkdf2Iterations = 120000,
    this.maxFailedLogins = 5,
    this.failedLoginWindow = const Duration(minutes: 5),
    this.lockoutDuration = const Duration(minutes: 2),
    this.rateLimitScale = 1,
    this.trustProxy = false,
    this.tlsCertPath,
    this.tlsKeyPath,
    this.adminKey,
    this.seedDemoUsers = true,
    this.quiet = false,
    this.discoveryPort = 0,
    this.apkPath,
    this.publicUrl,
    this.tunnel = 'off',
    this.serverId,
  });

  final String host;
  final int port;

  /// UDP port of the LAN discovery responder (8099 when started from the
  /// command line). 0 disables it.
  final int discoveryPort;

  /// Android APK offered at `/download/app.apk` (null disables the route).
  final String? apkPath;

  /// Fixed public address of this server (a cloud host, a router port
  /// forward or a named tunnel). When known, it is put in every login QR so
  /// a phone on ANY network — mobile data included — can reach the server.
  final String? publicUrl;

  /// Built-in internet tunnel: `off`, `auto`, `cloudflared` or `ssh`
  /// (see `PublicTunnel`). `bin/server.dart` defaults to `auto`.
  final String tunnel;

  static const tunnelModes = {'off', 'auto', 'cloudflared', 'ssh'};

  /// Fixed server id (`--server-id` / `QR_SERVER_ID`). A cloud host whose
  /// disk is wiped on every restart sets it so the app keeps recognising the
  /// server. Null = generated once and stored in the database.
  final String? serverId;

  static final serverIdPattern = RegExp(r'^[A-Za-z0-9_-]{8,64}$');

  /// Forwarding headers from LOOPBACK peers are believed when a local tunnel
  /// client (cloudflared / ssh) relays the internet traffic to this server.
  bool get trustLoopbackProxy => tunnel != 'off' || publicUrl != null;

  /// Path of the SQLite database file, or `:memory:` for tests.
  final String dbPath;

  /// Folder of the static web demo (served at `/`). `null` disables it.
  final String? webRoot;

  /// Lifetime of a QR code. The requirement asks for 60–120 seconds.
  final Duration qrTtl;

  /// After approval the browser must redeem the login within this window.
  final Duration redeemWindow;

  final Duration mobileTokenTtl;
  final Duration webSessionTtl;
  final int pbkdf2Iterations;
  final int maxFailedLogins;
  final Duration failedLoginWindow;
  final Duration lockoutDuration;

  /// Multiplier for every rate limit (tests use large values).
  final double rateLimitScale;

  /// Honour `X-Forwarded-For` (only when running behind a trusted proxy).
  final bool trustProxy;

  final String? tlsCertPath;
  final String? tlsKeyPath;
  final String? adminKey;
  final bool seedDemoUsers;
  final bool quiet;

  bool get https => tlsCertPath != null && tlsKeyPath != null;

  factory ServerConfig.from(
    List<String> args,
    Map<String, String> env, {
    String defaultTunnel = 'off',
  }) {
    final flags = <String, String>{};
    for (final a in args) {
      if (!a.startsWith('--')) continue;
      final eq = a.indexOf('=');
      if (eq == -1) {
        flags[a.substring(2)] = 'true';
      } else {
        flags[a.substring(2, eq)] = a.substring(eq + 1);
      }
    }
    String? read(String flag, String envName) => flags[flag] ?? env[envName];

    // Cloud hosting (Render sets RENDER=true, PORT and RENDER_EXTERNAL_URL):
    // listen on the port the platform assigns, publish the fixed HTTPS
    // address in every QR, trust the platform's reverse proxy for the
    // visitor's address, and skip LAN discovery (there is no LAN there).
    final onRender = env['RENDER'] == 'true';

    final ttl = int.tryParse(read('qr-ttl', 'QR_TTL_SECONDS') ?? '') ?? 90;
    if (ttl < 30 || ttl > 300) {
      throw ArgumentError('QR TTL must be between 30 and 300 seconds');
    }

    final webRoot =
        read('web-root', 'QR_WEB_ROOT') ??
        (Directory('../web_demo').existsSync() ? '../web_demo' : null);

    const defaultApk = '../documentation/apk/qr_login_app-release.apk';
    final apkPath =
        read('apk', 'QR_APK_PATH') ??
        (File(defaultApk).existsSync() ? defaultApk : null);

    var tunnel = (read('tunnel', 'QR_TUNNEL') ?? defaultTunnel).toLowerCase();
    if (tunnel == 'true' || tunnel == 'on') tunnel = 'auto';
    if (tunnel == 'false' || tunnel == 'no') tunnel = 'off';
    if (!tunnelModes.contains(tunnel)) {
      throw ArgumentError('--tunnel must be one of ${tunnelModes.join(', ')}');
    }

    var publicUrl = (read('public-url', 'QR_PUBLIC_URL') ?? env['RENDER_EXTERNAL_URL'])
        ?.trim()
        .replaceAll(RegExp(r'/+$'), '');
    if (publicUrl != null && publicUrl.isEmpty) publicUrl = null;
    if (publicUrl != null &&
        !RegExp(r'^https?://[A-Za-z0-9.\-]+(?::\d{1,5})?$').hasMatch(publicUrl)) {
      throw ArgumentError('--public-url must look like https://host[:port]');
    }

    final serverId = read('server-id', 'QR_SERVER_ID')?.trim();
    if (serverId != null && serverId.isNotEmpty && !serverIdPattern.hasMatch(serverId)) {
      throw ArgumentError('--server-id must be 8-64 characters of A-Z a-z 0-9 _ -');
    }

    return ServerConfig(
      publicUrl: publicUrl,
      serverId: serverId == null || serverId.isEmpty ? null : serverId,
      tunnel: tunnel,
      discoveryPort:
          int.tryParse(read('discovery-port', 'QR_DISCOVERY_PORT') ?? '') ??
          (onRender ? 0 : 8099),
      apkPath: apkPath,
      host: read('host', 'QR_HOST') ?? '0.0.0.0',
      port: int.tryParse(read('port', 'QR_PORT') ?? env['PORT'] ?? '') ?? 8090,
      dbPath: read('db', 'QR_DB_PATH') ?? 'data/qr_login.db',
      webRoot: webRoot,
      qrTtl: Duration(seconds: ttl),
      trustProxy: (read('trust-proxy', 'QR_TRUST_PROXY') ?? (onRender ? 'true' : '')) == 'true',
      tlsCertPath: read('tls-cert', 'QR_TLS_CERT'),
      tlsKeyPath: read('tls-key', 'QR_TLS_KEY'),
      adminKey: read('admin-key', 'QR_ADMIN_KEY'),
      pbkdf2Iterations:
          int.tryParse(read('pbkdf2-iterations', 'QR_PBKDF2_ITERATIONS') ?? '') ??
          120000,
    );
  }
}
