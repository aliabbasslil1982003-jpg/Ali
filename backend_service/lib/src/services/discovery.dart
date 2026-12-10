import 'dart:convert';
import 'dart:io';

/// LAN discovery responder.
///
/// The phone broadcasts the probe `QRLOGIN_DISCOVER_V1` on UDP port 8099 and
/// the server answers (unicast) with the URLs at which it can be reached. This
/// lets the app find the server automatically when the PC's DHCP address
/// changes. The answer contains no secret; the app always asks the user to
/// confirm a discovered server before using it (a LAN attacker could also
/// answer probes), and production deployments use a fixed HTTPS domain.
class DiscoveryResponder {
  DiscoveryResponder({
    required this.port,
    required this.httpPort,
    required this.https,
    required this.lanUrls,
    this.serverId = '',
    this.quiet = false,
  });

  /// Stable identity of the server, so the phone can recognise it on any
  /// network (it is verified with the identity proof before use).
  final String serverId;

  static const probe = 'QRLOGIN_DISCOVER_V1';

  final int port;
  final int httpPort;
  final bool https;
  final List<String> Function() lanUrls;
  final bool quiet;

  RawDatagramSocket? _socket;

  /// Actual bound port (useful when [port] is 0 in tests).
  int? get boundPort => _socket?.port;

  Future<void> start() async {
    final socket = await RawDatagramSocket.bind(InternetAddress.anyIPv4, port);
    _socket = socket;
    socket.listen((event) {
      if (event != RawSocketEvent.read) return;
      final dg = socket.receive();
      if (dg == null || dg.data.length > 64) return;
      if (utf8.decode(dg.data, allowMalformed: true).trim() != probe) return;
      final reply = utf8.encode(
        jsonEncode({
          'service': 'qr-login',
          'version': 1,
          'serverId': serverId,
          'port': httpPort,
          'https': https,
          'urls': lanUrls(),
        }),
      );
      socket.send(reply, dg.address, dg.port);
      if (!quiet) {
        stdout.writeln(
          '[${DateTime.now().toUtc().toIso8601String()}] DISCOVERY answered ${dg.address.address}:${dg.port}',
        );
      }
    });
  }

  void close() => _socket?.close();
}
