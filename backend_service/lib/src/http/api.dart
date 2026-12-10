import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:shelf/shelf.dart';
import 'package:shelf_router/shelf_router.dart';

import '../core/api_error.dart';
import '../core/config.dart';
import '../security/crypto_utils.dart';
import '../security/rate_limiter.dart';
import '../services/audit_log.dart';
import '../services/auth_service.dart';
import '../services/event_hub.dart';
import '../services/qr_session_service.dart';
import '../services/qr_svg.dart';
import 'http_utils.dart';

/// REST + SSE API of the QR login service.
class Api {
  Api({
    required this.config,
    required this.auth,
    required this.sessions,
    required this.events,
    required this.limiters,
    required this.audit,
    required this.adminKey,
    required this.lanUrls,
    required this.serverId,
    String? Function()? publicUrl,
  }) : publicUrl = publicUrl ?? (() => config.publicUrl),
       trust = ProxyTrust(
         trustProxy: config.trustProxy,
         trustLoopback: config.trustLoopbackProxy,
       );

  static const version = '1.1.0';

  final ServerConfig config;
  final AuthService auth;
  final QrSessionService sessions;
  final SessionEventHub events;
  final RateLimiters limiters;
  final AuditLog audit;
  final String adminKey;

  /// Current LAN addresses of this machine (refreshed when the PC changes
  /// network).
  final List<String> Function() lanUrls;

  /// Stable identity of this server installation.
  final String serverId;

  /// Verified internet address of this server (built-in tunnel or
  /// `--public-url`), or null when it is only reachable on the LAN.
  final String? Function() publicUrl;

  /// Which forwarding headers are believed (see [ProxyTrust]).
  final ProxyTrust trust;

  Router get router {
    final r = Router(notFoundHandler: _notFound);

    // ---- Public -----------------------------------------------------------
    r.get('/api/v1/health', (Request req) {
      return jsonResponse({
        'status': 'ok',
        'service': 'qr-login-backend',
        'version': version,
        'serverId': serverId,
        'serverTime': DateTime.now().toUtc().toIso8601String(),
      });
    });
    r.get('/api/v1/info', (Request req) {
      return jsonResponse({
        'name': 'QR Login – Project 06',
        'version': version,
        'serverId': serverId,
        'qrTtlSeconds': config.qrTtl.inSeconds,
        'https': config.https,
        'publicUrl': _publicFor(req),
        'lanUrls': lanUrls(),
        'apk': _apkInfo(req),
      });
    });

    // Server-identity proof used by the app before trusting a new address.
    r.post('/api/v1/mobile/server-proof', (Request req) async {
      final ip = _ip(req);
      _limit(limiters.polling, 'ip:$ip', ip);
      final body = await readJsonBody(req);
      return jsonResponse(
        auth.serverProof(
          tokenRef: requireString(body, 'tokenRef', maxLength: 64),
          challenge: requireString(body, 'challenge', maxLength: 128),
        ),
      );
    });

    // ---- Browser (web demo) -------------------------------------------
    r.post('/api/v1/qr/sessions', (Request req) {
      _sameOrigin(req);
      final ip = _ip(req);
      _limit(limiters.createSession, 'ip:$ip', ip);
      final host = requestHost(req, trust);
      final origin =
          req.headers['origin'] ?? (host == null ? null : '${_scheme(req)}://$host');
      return jsonResponse(
        sessions.create(
          ip: ip,
          userAgent: req.headers['user-agent'],
          origin: origin,
          qrOrigin: _reachableOrigin(req),
        ),
        status: 201,
      );
    });

    r.get('/api/v1/qr/sessions/<id>/status', (Request req, String id) {
      final ip = _ip(req);
      _limit(limiters.polling, 'ip:$ip', ip);
      return jsonResponse(
        sessions.browserStatus(id, req.headers['x-browser-token']),
      );
    });

    r.get('/api/v1/qr/sessions/<id>/events', (Request req, String id) {
      final ip = _ip(req);
      _limit(limiters.polling, 'ip:$ip', ip);
      return _sse(id, req.headers['x-browser-token']);
    });

    r.post('/api/v1/qr/sessions/<id>/redeem', (Request req, String id) {
      _sameOrigin(req);
      final ip = _ip(req);
      _limit(limiters.redeem, 'ip:$ip', ip);
      final result = sessions.redeem(
        sessionId: id,
        browserToken: req.headers['x-browser-token'],
        ip: ip,
        userAgent: req.headers['user-agent'],
      );
      final cookie = [
        '${AuthService.webCookieName}=${result.webToken}',
        'Path=/',
        'HttpOnly',
        'SameSite=Strict',
        'Max-Age=${config.webSessionTtl.inSeconds}',
        if (_scheme(req) == 'https') 'Secure',
      ].join('; ');
      return jsonResponse(result.body, headers: {'set-cookie': cookie});
    });

    r.post('/api/v1/qr/sessions/<id>/cancel', (Request req, String id) {
      _sameOrigin(req);
      final ip = _ip(req);
      _limit(limiters.polling, 'ip:$ip', ip);
      return jsonResponse(
        sessions.cancel(
          sessionId: id,
          browserToken: req.headers['x-browser-token'],
          ip: ip,
        ),
      );
    });

    r.get('/api/v1/web/me', (Request req) {
      final who = auth.authenticateWeb(req.headers['cookie']);
      return jsonResponse({
        'user': {'username': who.username, 'displayName': who.displayName},
        'session': {
          'createdAt': _iso(who.createdAt),
          'expiresAt': _iso(who.expiresAt),
          ...sessions.sessionInfoForWeb(who.qrSessionId),
        },
      });
    });

    r.post('/api/v1/web/logout', (Request req) {
      _sameOrigin(req);
      final who = auth.authenticateWeb(req.headers['cookie']);
      auth.logoutWeb(who, _ip(req));
      return jsonResponse(
        {'status': 'logged_out'},
        headers: {
          'set-cookie':
              '${AuthService.webCookieName}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0',
        },
      );
    });

    // ---- Mobile app -----------------------------------------------------
    r.post('/api/v1/mobile/login', (Request req) async {
      final ip = _ip(req);
      _limit(limiters.login, 'ip:$ip', ip);
      final body = await readJsonBody(req);
      return jsonResponse(
        await auth.login(
          username: requireString(body, 'username', maxLength: 64),
          password: requireString(body, 'password', maxLength: 128),
          deviceName: optionalString(body, 'deviceName', maxLength: 64) ?? '',
          ip: ip,
        ),
      );
    });

    r.post('/api/v1/mobile/logout', (Request req) {
      final who = auth.authenticate(req.headers['authorization']);
      auth.logout(who, _ip(req));
      return jsonResponse({'status': 'logged_out'});
    });

    r.get('/api/v1/mobile/me', (Request req) {
      final who = auth.authenticate(req.headers['authorization']);
      return jsonResponse(auth.profile(who));
    });

    r.post('/api/v1/mobile/qr/scan', (Request req) async {
      final ip = _ip(req);
      final who = auth.authenticate(req.headers['authorization']);
      _limit(limiters.scan, 'user:${who.userId}', ip);
      _limit(limiters.scan, 'ip:$ip', ip);
      final body = await readJsonBody(req);
      return jsonResponse(
        sessions.scan(
          payload: requireString(body, 'qrPayload', maxLength: 256),
          who: who,
          ip: ip,
        ),
      );
    });

    r.post('/api/v1/mobile/qr/sessions/<id>/decision', (
      Request req,
      String id,
    ) async {
      final ip = _ip(req);
      final who = auth.authenticate(req.headers['authorization']);
      _limit(limiters.decision, 'user:${who.userId}', ip);
      final body = await readJsonBody(req);
      return jsonResponse(
        sessions.decide(
          sessionId: id,
          ticket: requireString(body, 'ticket', maxLength: 64),
          decision: requireString(body, 'decision', maxLength: 16),
          matchCode: optionalString(body, 'matchCode', maxLength: 4),
          who: who,
          ip: ip,
        ),
      );
    });

    r.get('/api/v1/mobile/history', (Request req) {
      final who = auth.authenticate(req.headers['authorization']);
      return jsonResponse({'items': sessions.history(who.userId)});
    });

    // ---- Admin / monitoring (requires X-Admin-Key) ----------------------
    r.get('/api/v1/admin/audit', (Request req) {
      _requireAdmin(req);
      final limit = int.tryParse(req.url.queryParameters['limit'] ?? '') ?? 100;
      final since = int.tryParse(req.url.queryParameters['since'] ?? '');
      return jsonResponse({
        'items': audit.recent(limit: limit, sinceId: since),
      });
    });
    r.get('/api/v1/admin/stats', (Request req) {
      _requireAdmin(req);
      return jsonResponse({
        'sessionsByStatus': sessions.countsByStatus(),
        'auditBySeverity': {
          for (final s in Severity.values) s.name: audit.count(severity: s),
        },
        'liveBrowserStreams': events.activeSubscriptions,
        'rateLimiterKeys': {
          for (final l in limiters.all) l.name: l.trackedKeys,
        },
      });
    });

    return r;
  }

  // ---------------------------------------------------------------------------

  /// Server-Sent Events stream: pushes the session status to the browser the
  /// instant the phone scans / approves / rejects, or the code expires.
  Response _sse(String id, String? browserToken) {
    // Validates the browser token before opening the stream.
    final initial = sessions.browserStatus(id, browserToken);
    final controller = StreamController<List<int>>();
    StreamSubscription<String>? sub;
    Timer? heartbeat;
    Timer? deadline;

    void close() {
      heartbeat?.cancel();
      deadline?.cancel();
      sub?.cancel();
      if (!controller.isClosed) controller.close();
    }

    bool sendStatus(Map<String, Object?> view) {
      if (controller.isClosed) return false;
      controller.add(
        utf8.encode('event: status\ndata: ${jsonEncode(view)}\n\n'),
      );
      return SessionStatus.parse(view['status'] as String).isTerminal;
    }

    controller.onListen = () {
      controller.add(utf8.encode('retry: 3000\n\n'));
      if (sendStatus(initial)) {
        close();
        return;
      }
      sub = events.subscribe(id).listen((_) {
        try {
          if (sendStatus(sessions.browserStatus(id, browserToken))) close();
        } catch (_) {
          close();
        }
      });
      heartbeat = Timer.periodic(const Duration(seconds: 15), (_) {
        if (!controller.isClosed) controller.add(utf8.encode(': ping\n\n'));
      });
      deadline = Timer(
        config.qrTtl + config.redeemWindow + const Duration(seconds: 10),
        close,
      );
    };
    controller.onCancel = close;

    return Response.ok(
      controller.stream,
      headers: {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-store',
        'x-accel-buffering': 'no',
      },
      context: {'shelf.io.buffer_output': false},
    );
  }

  /// Download information for the Android app, with a QR code of the LAN
  /// download link so a phone can install the app by scanning the screen.
  /// Evaluated per request so a rebuilt APK — or a new network — is picked up
  /// without a restart.
  Map<String, Object?> _apkInfo(Request req) {
    final path = config.apkPath;
    final file = path == null ? null : File(path);
    if (file == null || !file.existsSync()) return {'available': false};
    final lan = lanUrls();
    // The internet address works for every phone (Wi-Fi or mobile data).
    final base = _publicFor(req) ?? (lan.isEmpty ? null : lan.first);
    final url = base == null ? null : '$base$apkRoute';
    return {
      'available': true,
      'path': apkRoute,
      'sizeBytes': file.lengthSync(),
      'downloadUrl': url,
      if (url != null) 'qrImage': _qrCache[url] ??= renderQrSvgDataUri(url),
    };
  }

  final _qrCache = <String, String>{};

  /// Address of this server that a PHONE can reach, put in the login QR.
  /// 1. The verified internet address (tunnel / `--public-url`): reachable
  ///    from any network, mobile data included.
  /// 2. The name the page was opened with (LAN address or host name).
  /// 3. The machine's current LAN address when the page was opened as
  ///    localhost.
  /// The app additionally finds the server on the LAN by its server id, so
  /// preferring the internet address never prevents local operation.
  String _reachableOrigin(Request req) {
    final public = _publicFor(req);
    if (public != null) return public;
    final scheme = _scheme(req);
    final host = requestHost(req, trust) ?? '';
    final name = host.split(':').first.toLowerCase();
    final local = name.isEmpty || name == 'localhost' || name.startsWith('127.') || name == '[';
    if (!local && QrSessionService.originPattern.hasMatch('$scheme://$host')) {
      return '$scheme://$host';
    }
    final lan = lanUrls();
    if (lan.isNotEmpty) return lan.first;
    return host.isEmpty ? '$scheme://localhost:${config.port}' : '$scheme://$host';
  }

  /// The internet address of this server: the verified tunnel address or
  /// `--public-url`, or — on a hosting platform whose HTTPS proxy is trusted
  /// (`--trust-proxy`) — the public HTTPS name the visitor used. Any cloud
  /// host therefore works without configuring its address. Null on a plain
  /// LAN server.
  String? _publicFor(Request req) {
    final fixed = publicUrl();
    if (fixed != null) return fixed;
    if (!trust.trustProxy || _scheme(req) != 'https') return null;
    final origin = 'https://${requestHost(req, trust) ?? ''}';
    return QrSessionService.originPattern.hasMatch(origin) ? origin : null;
  }

  static const apkRoute = '/download/app.apk';

  String _ip(Request req) => clientIp(req, trust);

  String _scheme(Request req) => requestScheme(req, trust, tls: config.https);

  void _sameOrigin(Request req) => checkSameOrigin(req, expectedHost: requestHost(req, trust));

  void _limit(SlidingWindowRateLimiter limiter, String key, String ip) {
    final d = limiter.hit(key);
    if (!d.allowed) {
      audit.record(
        'security.rate_limited',
        severity: Severity.warning,
        ip: ip,
        details: {'limiter': limiter.name},
      );
      throw ApiError.rateLimited(d.retryAfter);
    }
  }

  void _requireAdmin(Request req) {
    final key = req.headers['x-admin-key'];
    if (key == null || !constantTimeEquals(key, adminKey)) {
      throw ApiError.unauthorized;
    }
  }

  static Response _notFound(Request req) => errorResponse(ApiError.notFound);

  static String _iso(int ms) =>
      DateTime.fromMillisecondsSinceEpoch(ms, isUtc: true).toIso8601String();
}
