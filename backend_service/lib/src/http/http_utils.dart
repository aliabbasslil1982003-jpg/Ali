import 'dart:convert';
import 'dart:io';

import 'package:shelf/shelf.dart';

import '../core/api_error.dart';

const _maxJsonBody = 16 * 1024;

const jsonHeaders = {
  'content-type': 'application/json; charset=utf-8',
  'cache-control': 'no-store',
};

Response jsonResponse(Object? body, {int status = 200, Map<String, String>? headers}) =>
    Response(
      status,
      body: jsonEncode(body),
      headers: {...jsonHeaders, ...?headers},
    );

Response errorResponse(ApiError e) => jsonResponse(
  e.toJson(),
  status: e.status,
  headers: {
    if (e.retryAfter != null) 'retry-after': '${e.retryAfter!.inSeconds + 1}',
  },
);

/// Reads and validates a JSON object body (size limit + content type).
Future<Map<String, Object?>> readJsonBody(Request req) async {
  final type = req.headers['content-type'] ?? '';
  if (!type.toLowerCase().startsWith('application/json')) {
    throw ApiError.unsupportedMediaType;
  }
  final declared = req.contentLength;
  if (declared != null && declared > _maxJsonBody) throw ApiError.payloadTooLarge;

  final bytes = <int>[];
  await for (final chunk in req.read()) {
    bytes.addAll(chunk);
    if (bytes.length > _maxJsonBody) throw ApiError.payloadTooLarge;
  }
  if (bytes.isEmpty) return {};
  try {
    final decoded = jsonDecode(utf8.decode(bytes));
    if (decoded is Map<String, Object?>) return decoded;
  } on FormatException {
    // fall through
  }
  throw ApiError.badRequest;
}

String requireString(Map<String, Object?> body, String key, {int maxLength = 512}) {
  final v = body[key];
  if (v is! String || v.isEmpty || v.length > maxLength) throw ApiError.badRequest;
  return v;
}

String? optionalString(Map<String, Object?> body, String key, {int maxLength = 512}) {
  final v = body[key];
  if (v == null) return null;
  if (v is! String || v.length > maxLength) throw ApiError.badRequest;
  return v;
}

/// Which forwarding headers (`X-Forwarded-*`, `CF-Connecting-IP`) may be
/// believed for a request.
///
/// * [trustProxy] — the operator declared a reverse proxy (`--trust-proxy`).
/// * [trustLoopback] — the built-in internet tunnel is enabled. Its client
///   (cloudflared / ssh) runs on THIS machine and connects from the loopback
///   interface, so only loopback peers are believed. A remote client can
///   never appear as a loopback peer, so it cannot forge these headers to
///   dodge rate limiting or fake its address.
class ProxyTrust {
  const ProxyTrust({this.trustProxy = false, this.trustLoopback = false});

  final bool trustProxy;
  final bool trustLoopback;

  static const none = ProxyTrust();

  bool appliesTo(Request req) {
    if (trustProxy) return true;
    if (!trustLoopback) return false;
    final info = req.context['shelf.io.connection_info'];
    return info is HttpConnectionInfo && info.remoteAddress.isLoopback;
  }
}

/// Resolves the client IP. Forwarding headers are honoured ONLY when
/// [trust] allows it for this request (see [ProxyTrust]); otherwise a client
/// could forge them to dodge rate limiting.
String clientIp(Request req, [ProxyTrust trust = ProxyTrust.none]) {
  if (trust.appliesTo(req)) {
    for (final header in const ['cf-connecting-ip', 'x-forwarded-for']) {
      final first = req.headers[header]?.split(',').first.trim();
      if (first != null && InternetAddress.tryParse(first) != null) return first;
    }
  }
  final info = req.context['shelf.io.connection_info'];
  if (info is HttpConnectionInfo) return info.remoteAddress.address;
  return 'unknown';
}

/// Scheme the CLIENT used: "https" when the server terminates TLS itself or
/// when a trusted tunnel/proxy reports that the visitor used HTTPS.
String requestScheme(Request req, ProxyTrust trust, {required bool tls}) {
  if (tls) return 'https';
  if (trust.appliesTo(req)) {
    final proto = req.headers['x-forwarded-proto']?.split(',').first.trim().toLowerCase();
    if (proto == 'https') return 'https';
  }
  return 'http';
}

/// Host name (and port) the CLIENT used, e.g. the public tunnel name.
String? requestHost(Request req, ProxyTrust trust) {
  if (trust.appliesTo(req)) {
    final forwarded = req.headers['x-forwarded-host']?.split(',').first.trim();
    if (forwarded != null && forwarded.isNotEmpty) return forwarded;
  }
  return req.headers['host'];
}

/// Rejects cross-site browser requests to state-changing endpoints (CSRF
/// defence in depth, in addition to SameSite=Strict cookies). [expectedHost]
/// is the host the visitor used (see [requestHost]).
void checkSameOrigin(Request req, {String? expectedHost}) {
  final origin = req.headers['origin'];
  if (origin == null) return; // non-browser client (the mobile app, tests)
  final host = expectedHost ?? req.headers['host'];
  final parsed = Uri.tryParse(origin);
  if (parsed == null || host == null || parsed.authority != host) {
    throw ApiError.originMismatch;
  }
}
