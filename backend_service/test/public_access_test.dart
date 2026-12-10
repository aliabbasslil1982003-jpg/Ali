import 'dart:io';

import 'package:qr_login_backend/qr_login_backend.dart';
import 'package:qr_login_backend/src/http/http_utils.dart';
import 'package:shelf/shelf.dart';
import 'package:test/test.dart';

import 'support/harness.dart';

/// Access from ANY network (other Wi-Fi, mobile data): the public HTTPS
/// address of the built-in tunnel goes into the login QR, and requests
/// relayed by the tunnel are handled with the visitor's real scheme, host
/// and IP — without letting remote clients forge those headers.
const publicUrl = 'https://quiet-river-demo.trycloudflare.com';
const publicHost = 'quiet-river-demo.trycloudflare.com';
const chromeUa =
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
    '(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36';

class _Peer implements HttpConnectionInfo {
  _Peer(String ip) : remoteAddress = InternetAddress(ip);
  @override
  final InternetAddress remoteAddress;
  @override
  int get remotePort => 50000;
  @override
  int get localPort => 8090;
}

Request _req(String peer, Map<String, String> headers) => Request(
  'GET',
  Uri.parse('http://localhost:8090/api/v1/health'),
  headers: headers,
  context: {'shelf.io.connection_info': _Peer(peer)},
);

void main() {
  group('configuration', () {
    test('tunnel: off in the library, auto from the command line', () {
      expect(ServerConfig.from([], {}).tunnel, 'off');
      expect(ServerConfig.from([], {}, defaultTunnel: 'auto').tunnel, 'auto');
      expect(ServerConfig.from(['--tunnel=off'], {}, defaultTunnel: 'auto').tunnel, 'off');
      expect(ServerConfig.from(['--tunnel'], {}).tunnel, 'auto');
      expect(ServerConfig.from([], {'QR_TUNNEL': 'ssh'}).tunnel, 'ssh');
      expect(() => ServerConfig.from(['--tunnel=ftp'], {}), throwsArgumentError);
    });

    test('public URL is validated and normalised', () {
      expect(ServerConfig.from(['--public-url=$publicUrl/'], {}).publicUrl, publicUrl);
      expect(ServerConfig.from([], {'QR_PUBLIC_URL': publicUrl}).publicUrl, publicUrl);
      expect(() => ServerConfig.from(['--public-url=javascript:alert(1)'], {}), throwsArgumentError);
      expect(() => ServerConfig.from(['--public-url=https://x.org/path'], {}), throwsArgumentError);
    });

    test('forwarding headers are trusted only with a tunnel or a public URL', () {
      expect(const ServerConfig().trustLoopbackProxy, isFalse);
      expect(const ServerConfig(tunnel: 'auto').trustLoopbackProxy, isTrue);
      expect(const ServerConfig(publicUrl: publicUrl).trustLoopbackProxy, isTrue);
    });
  });

  group('tunnel output parsing', () {
    test('Cloudflare quick-tunnel banner', () {
      const line =
          '2026-12-07T10:00:00Z INF |  https://quiet-river-demo.trycloudflare.com              |';
      expect(PublicTunnel.parseUrl(line), publicUrl);
    });

    test('localhost.run banner', () {
      expect(
        PublicTunnel.parseUrl(
          '3f2a9c1d7e5b40.lhr.life tunneled with tls termination, https://3f2a9c1d7e5b40.lhr.life',
        ),
        'https://3f2a9c1d7e5b40.lhr.life',
      );
    });

    test("the providers' own service addresses are ignored", () {
      expect(PublicTunnel.parseUrl('Requesting new quick Tunnel on https://api.trycloudflare.com'), isNull);
      expect(PublicTunnel.parseUrl('visit https://admin.localhost.run/ to get a domain'), isNull);
      expect(PublicTunnel.parseUrl('https://localhost.run/docs/forever-free/'), isNull);
    });
  });

  group('provider selection', () {
    late Directory tools;
    setUp(() async => tools = await Directory.systemTemp.createTemp('qr_tools_'));
    tearDown(() async => tools.delete(recursive: true));

    void fakeTool(String name) => File(
      '${tools.path}${Platform.pathSeparator}${Platform.isWindows ? '$name.exe' : name}',
    ).writeAsStringSync('');

    PublicTunnel tunnel(String mode, {bool https = false}) => PublicTunnel(
      localPort: 8090,
      serverId: 'SrvTestId001',
      mode: mode,
      localHttps: https,
      searchDirs: [tools.path],
      searchPath: false,
      knownHostsFile: 'kh',
    );

    test('cloudflared in tools/ is preferred (quick tunnel, no account)', () {
      fakeTool('cloudflared');
      fakeTool('ssh');
      final c = tunnel('auto').command()!;
      expect(c.provider, 'cloudflared');
      expect(c.args, ['tunnel', '--no-autoupdate', '--url', 'http://localhost:8090']);
      expect(
        tunnel('auto', https: true).command()!.args,
        containsAll(['https://localhost:8090', '--no-tls-verify']),
      );
    });

    test('ssh (built into Windows) is the fallback, with a private known_hosts', () {
      fakeTool('ssh');
      final c = tunnel('auto').command()!;
      expect(c.provider, 'ssh');
      expect(c.args, containsAllInOrder(['-R', '80:localhost:8090', 'nokey@localhost.run']));
      expect(c.args, containsAll(['UserKnownHostsFile=kh', 'BatchMode=yes']));
      expect(tunnel('cloudflared').command(), isNull);
    });

    test('no tool available: no tunnel, the server stays LAN-only', () {
      expect(tunnel('auto').command(), isNull);
    });

    test('a candidate address is accepted only if it reaches THIS server', () async {
      final h = await Harness.start();
      addTearDown(h.close);
      final local = 'http://127.0.0.1:${h.server.port}';
      final ours = PublicTunnel(localPort: h.server.port, serverId: h.app.serverId);
      final other = PublicTunnel(localPort: h.server.port, serverId: 'AnotherSrv01');
      expect(await ours.isOurServer(local), isTrue);
      expect(await other.isOurServer(local), isFalse);
      expect(await ours.isOurServer('http://127.0.0.1:1'), isFalse);
    });
  });

  group('forwarding headers', () {
    const tunnelTrust = ProxyTrust(trustLoopback: true);
    const forwarded = {
      'host': publicHost,
      'x-forwarded-proto': 'https',
      'cf-connecting-ip': '203.0.113.7',
      'x-forwarded-for': '203.0.113.7',
    };

    test('believed from the local tunnel client (loopback peer)', () {
      final r = _req('127.0.0.1', forwarded);
      expect(clientIp(r, tunnelTrust), '203.0.113.7');
      expect(requestScheme(r, tunnelTrust, tls: false), 'https');
      expect(requestHost(r, tunnelTrust), publicHost);
    });

    test('ignored from a remote peer, even with the tunnel enabled', () {
      final r = _req('198.51.100.4', {...forwarded, 'x-forwarded-host': 'evil.example'});
      expect(clientIp(r, tunnelTrust), '198.51.100.4');
      expect(requestScheme(r, tunnelTrust, tls: false), 'http');
      expect(requestHost(r, tunnelTrust), publicHost); // the real Host header
    });

    test('ignored when no tunnel/proxy is configured', () {
      final r = _req('127.0.0.1', forwarded);
      expect(clientIp(r, ProxyTrust.none), '127.0.0.1');
      expect(requestScheme(r, ProxyTrust.none, tls: false), 'http');
    });

    test('malformed forwarded IPs are not used (no log injection)', () {
      final r = _req('127.0.0.1', {'cf-connecting-ip': '1.2.3.4\nFAKE', 'x-forwarded-for': 'x'});
      expect(clientIp(r, tunnelTrust), '127.0.0.1');
    });
  });

  group('server reachable from any network', () {
    test('the verified public URL is put in every QR and in /info', () async {
      final h = await Harness.start(publicUrl: publicUrl);
      addTearDown(h.close);
      final s = await h.createSession();
      expect(s.payload, startsWith('QRL2|$publicUrl|${h.app.serverId}|'));
      final info = body(await h.client.get(h.uri('/api/v1/info')));
      expect(info['publicUrl'], publicUrl);
    });

    test('without one, the QR keeps the address the page was opened with', () async {
      final h = await Harness.start();
      addTearDown(h.close);
      final s = await h.createSession();
      expect(s.payload, startsWith('QRL2|http://127.0.0.1:${h.server.port}|'));
      expect(body(await h.client.get(h.uri('/api/v1/info')))['publicUrl'], isNull);
    });

    test('the app download link uses the public URL', () async {
      final dir = await Directory.systemTemp.createTemp('qr_apk_');
      final apk = File('${dir.path}${Platform.pathSeparator}app.apk')..writeAsBytesSync([1, 2, 3]);
      final h = await Harness.start(publicUrl: publicUrl, apkPath: apk.path);
      addTearDown(() async {
        await h.close();
        await dir.delete(recursive: true);
      });
      final info = body(await h.client.get(h.uri('/api/v1/info')));
      expect((info['apk'] as Map)['downloadUrl'], '$publicUrl/download/app.apk');
    });

    test('full login through the HTTPS tunnel: real IP, HSTS and a Secure cookie', () async {
      final h = await Harness.start(publicUrl: publicUrl);
      addTearDown(h.close);
      final viaTunnel = {
        'host': publicHost,
        'origin': publicUrl,
        'x-forwarded-proto': 'https',
        'cf-connecting-ip': '203.0.113.7',
        'user-agent': chromeUa,
      };
      final created = await h.client.post(h.uri('/api/v1/qr/sessions'), headers: viaTunnel);
      expect(created.statusCode, 201, reason: created.body);
      expect(created.headers['strict-transport-security'], isNotNull);
      final s = CreatedSession(body(created));

      final phone = await h.login();
      final scanned = await h.scan(phone, s.payload);
      expect(scanned.statusCode, 200, reason: scanned.body);
      final request = body(scanned)['request'] as Map<String, dynamic>;
      expect(request['ip'], '203.0.113.7');
      expect(request['origin'], publicUrl);

      final code = await h.matchCodeShownInBrowser(s.id, s.token);
      final ticket = body(scanned)['ticket'] as String;
      final d = await h.decide(phone, s.id, ticket, 'approve', matchCode: code);
      expect(d.statusCode, 200, reason: d.body);

      final redeemed = await h.client.post(
        h.uri('/api/v1/qr/sessions/${s.id}/redeem'),
        headers: {...viaTunnel, 'x-browser-token': s.token},
      );
      expect(redeemed.statusCode, 200, reason: redeemed.body);
      final cookie = redeemed.headers['set-cookie']!;
      expect(cookie, contains('Secure'));
      expect(cookie, contains('HttpOnly'));
      expect(cookie, contains('SameSite=Strict'));
    });

    test('a cross-site page is still refused through the tunnel', () async {
      final h = await Harness.start(publicUrl: publicUrl);
      addTearDown(h.close);
      final r = await h.client.post(
        h.uri('/api/v1/qr/sessions'),
        headers: {'host': publicHost, 'origin': 'https://evil.example', 'x-forwarded-proto': 'https'},
      );
      expect(r.statusCode, 403);
      expect(errorCode(r), 'origin_mismatch');
    });

    test('without a tunnel, forged forwarding headers change nothing', () async {
      final h = await Harness.start();
      addTearDown(h.close);
      final r = await h.client.post(
        h.uri('/api/v1/qr/sessions'),
        headers: {
          'x-forwarded-proto': 'https',
          'cf-connecting-ip': '203.0.113.7',
          'x-forwarded-for': '203.0.113.7',
          'user-agent': chromeUa,
        },
      );
      expect(r.statusCode, 201);
      expect(r.headers['strict-transport-security'], isNull);
      final s = CreatedSession(body(r));
      expect(s.payload, startsWith('QRL2|http://127.0.0.1:'));
      final scanned = await h.scan(await h.login(), s.payload);
      expect((body(scanned)['request'] as Map)['ip'], '127.0.0.1');

      final forged = await h.client.post(
        h.uri('/api/v1/qr/sessions'),
        headers: {'origin': 'https://evil.example', 'x-forwarded-host': 'evil.example'},
      );
      expect(errorCode(forged), 'origin_mismatch');
    });
  });
}
