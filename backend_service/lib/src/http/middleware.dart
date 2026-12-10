import 'dart:io';

import 'package:shelf/shelf.dart';

import '../core/api_error.dart';
import 'http_utils.dart';

/// Converts [ApiError]s into JSON responses, hides internal errors from the
/// client and writes one access-log line per request (without query strings,
/// headers or bodies, so secrets are never written to the log).
Middleware errorAndAccessLog({required bool quiet, ProxyTrust trust = ProxyTrust.none}) {
  return (Handler inner) {
    return (Request req) async {
      final sw = Stopwatch()..start();
      Response res;
      try {
        res = await inner(req);
      } on ApiError catch (e) {
        res = errorResponse(e);
      } on HijackException {
        rethrow;
      } catch (e, st) {
        stderr.writeln('[ERROR] ${req.method} /${req.url.path}: $e\n$st');
        res = errorResponse(
          const ApiError(500, 'internal_error', 'حدث خطأ داخلي في الخادم.'),
        );
      }
      if (!quiet) {
        final ip = clientIp(req, trust);
        stdout.writeln(
          '[${DateTime.now().toUtc().toIso8601String()}] '
          '${req.method.padRight(5)} /${req.url.path} -> ${res.statusCode} '
          '(${sw.elapsedMilliseconds}ms) ip=$ip',
        );
      }
      return res;
    };
  };
}

/// Security headers applied to every response.
Middleware securityHeaders({required bool https, ProxyTrust trust = ProxyTrust.none}) {
  const csp = "default-src 'self'; script-src 'self'; style-src 'self'; "
      "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
      "object-src 'none'; base-uri 'none'; form-action 'self'; "
      "frame-ancestors 'none'";
  return (Handler inner) {
    return (Request req) async {
      final res = await inner(req);
      // HTTPS also when a trusted tunnel terminated TLS for the visitor.
      final secure = https || requestScheme(req, trust, tls: false) == 'https';
      return res.change(
        headers: {
          'content-security-policy': csp,
          // Prevents the QR page being framed by a phishing site (clickjacking
          // / QRLJacking via iframes).
          'x-frame-options': 'DENY',
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'no-referrer',
          'permissions-policy': 'camera=(), microphone=(), geolocation=()',
          'cross-origin-opener-policy': 'same-origin',
          'cross-origin-resource-policy': 'same-origin',
          if (secure)
            'strict-transport-security': 'max-age=31536000; includeSubDomains',
        },
      );
    };
  };
}
