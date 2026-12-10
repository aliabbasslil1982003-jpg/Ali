import 'package:qr_login_backend/qr_login_backend.dart';
import 'package:test/test.dart';

/// Permanent cloud hosting (Render): the server must take its port and its
/// fixed HTTPS address from the platform, trust the platform's proxy, and
/// keep the SAME server id although the platform wipes the disk on restart.
void main() {
  const renderUrl = 'https://qr-login-example.onrender.com';
  const renderEnv = {
    'RENDER': 'true',
    'PORT': '10000',
    'RENDER_EXTERNAL_URL': '$renderUrl/',
  };

  group('cloud hosting (Render)', () {
    test('port, public address, proxy and discovery come from the platform', () {
      final c = ServerConfig.from([], renderEnv, defaultTunnel: 'auto');
      expect(c.port, 10000);
      expect(c.publicUrl, renderUrl);
      expect(c.trustProxy, isTrue);
      expect(c.discoveryPort, 0, reason: 'no LAN in a data centre');
    });

    test('explicit flags still win over the platform values', () {
      final c = ServerConfig.from(
        ['--port=9000', '--public-url=https://other.example.org', '--trust-proxy=false'],
        renderEnv,
      );
      expect(c.port, 9000);
      expect(c.publicUrl, 'https://other.example.org');
      expect(c.trustProxy, isFalse);
    });

    test('outside the platform nothing changes (local demo defaults)', () {
      final c = ServerConfig.from([], {'RENDER_EXTERNAL_URL': renderUrl}, defaultTunnel: 'auto');
      expect(c.port, 8090);
      expect(c.trustProxy, isFalse);
      expect(c.discoveryPort, 8099);
      expect(ServerConfig.from([], {}).publicUrl, isNull);
    });

    test('server id can be pinned and is validated', () {
      expect(ServerConfig.from([], {'QR_SERVER_ID': 'Cloud_Server-01'}).serverId, 'Cloud_Server-01');
      expect(ServerConfig.from(['--server-id='], {}).serverId, isNull);
      expect(() => ServerConfig.from(['--server-id=a b'], {}), throwsArgumentError);
      expect(() => ServerConfig.from(['--server-id=short'], {}), throwsArgumentError);
    });

    test('a pinned server id survives a wiped database (restart on the cloud)', () {
      QrLoginServer boot() => QrLoginServer(
        config: const ServerConfig(
          dbPath: ':memory:',
          serverId: 'Cloud_Server-01',
          quiet: true,
          pbkdf2Iterations: 1000,
        ),
      );
      final first = boot();
      final second = boot(); // fresh, empty database
      expect(first.serverId, 'Cloud_Server-01');
      expect(second.serverId, first.serverId);
      first.close();
      second.close();
    });

    test('without a pinned id every new database gets its own id', () {
      QrLoginServer boot() => QrLoginServer(
        config: const ServerConfig(dbPath: ':memory:', quiet: true, pbkdf2Iterations: 1000),
      );
      final a = boot();
      final b = boot();
      expect(a.serverId, isNot(b.serverId));
      a.close();
      b.close();
    });
  });
}
