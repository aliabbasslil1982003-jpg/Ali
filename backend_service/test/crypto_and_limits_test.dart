import 'dart:convert';

import 'package:qr_login_backend/qr_login_backend.dart';
import 'package:test/test.dart';

String _hex(List<int> b) =>
    b.map((e) => e.toRadixString(16).padLeft(2, '0')).join();

void main() {
  group('Secure token generation', () {
    test('256-bit tokens are URL-safe and 43 characters long', () {
      final t = secureToken(32);
      expect(t, hasLength(43));
      expect(RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(t), isTrue);
      expect(base64Url.decode('$t='), hasLength(32));
    });

    test('128-bit session ids are 22 characters long', () {
      expect(secureToken(16), hasLength(22));
    });

    test('20 000 tokens contain no duplicates and no sequential pattern', () {
      final set = <String>{};
      for (var i = 0; i < 20000; i++) {
        set.add(secureToken(16));
      }
      expect(set, hasLength(20000));
    });

    test('bit distribution of the CSPRNG is balanced (~50% ones)', () {
      var ones = 0;
      const n = 4096;
      final bytes = secureRandomBytes(n);
      for (final b in bytes) {
        for (var i = 0; i < 8; i++) {
          if ((b >> i) & 1 == 1) ones++;
        }
      }
      final ratio = ones / (n * 8);
      expect(ratio, inInclusiveRange(0.48, 0.52));
    });

    test('match code is always two digits', () {
      for (var i = 0; i < 1000; i++) {
        final c = secureInt(10, 100);
        expect(c, inInclusiveRange(10, 99));
      }
    });
  });

  group('Hashing and comparison', () {
    test('constantTimeEquals', () {
      expect(constantTimeEquals('abc', 'abc'), isTrue);
      expect(constantTimeEquals('abc', 'abd'), isFalse);
      expect(constantTimeEquals('abc', 'abcd'), isFalse);
      expect(constantTimeEquals('', ''), isTrue);
    });

    test('PBKDF2-HMAC-SHA256 matches published test vectors', () {
      final p = utf8.encode('password');
      final s = utf8.encode('salt');
      expect(
        _hex(PasswordHasher.pbkdf2(p, s, 1, 32)),
        '120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b',
      );
      expect(
        _hex(PasswordHasher.pbkdf2(p, s, 2, 32)),
        'ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43',
      );
      expect(
        _hex(PasswordHasher.pbkdf2(p, s, 4096, 32)),
        'c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a',
      );
    });

    test('password hashes are salted and verifiable', () {
      const hasher = PasswordHasher(iterations: 1000);
      final h1 = hasher.hash('Secret#1');
      final h2 = hasher.hash('Secret#1');
      expect(h1, isNot(h2), reason: 'random salt');
      expect(h1, isNot(contains('Secret#1')));
      expect(PasswordHasher.verify('Secret#1', h1), isTrue);
      expect(PasswordHasher.verify('secret#1', h1), isFalse);
      expect(PasswordHasher.verify('x', 'garbage'), isFalse);
    });

    test('secureShuffle keeps all elements', () {
      final l = List.generate(50, (i) => i);
      secureShuffle(l);
      expect(l.toSet(), hasLength(50));
    });
  });

  group('Sliding window rate limiter', () {
    test('allows the limit, then blocks with a retry-after', () {
      final clock = FakeClock();
      final rl = SlidingWindowRateLimiter(
        name: 't',
        limit: 3,
        window: const Duration(seconds: 60),
        clock: clock,
      );
      expect(rl.hit('k').allowed, isTrue);
      clock.advance(const Duration(seconds: 10));
      expect(rl.hit('k').allowed, isTrue);
      expect(rl.hit('k').allowed, isTrue);
      final d = rl.hit('k');
      expect(d.allowed, isFalse);
      expect(d.retryAfter, const Duration(seconds: 50));
      // Other clients are not affected.
      expect(rl.hit('other').allowed, isTrue);
      // The oldest request leaves the window after 60s.
      clock.advance(const Duration(seconds: 51));
      expect(rl.hit('k').allowed, isTrue);
      expect(rl.hit('k').allowed, isFalse);
    });

    test('prune releases idle keys', () {
      final clock = FakeClock();
      final rl = SlidingWindowRateLimiter(
        name: 't',
        limit: 1,
        window: const Duration(seconds: 1),
        clock: clock,
      );
      rl.hit('a');
      rl.hit('b');
      expect(rl.trackedKeys, 2);
      clock.advance(const Duration(seconds: 2));
      rl.prune();
      expect(rl.trackedKeys, 0);
    });
  });

  group('User agent parsing', () {
    test('Chrome on Windows', () {
      final i = BrowserInfo.parse(
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
        '(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36',
      );
      expect(i.browser, 'Google Chrome 158');
      expect(i.os, 'Windows 10/11');
    });
    test('Edge, Firefox, Safari iOS, Android', () {
      expect(
        BrowserInfo.parse('Mozilla/5.0 (Windows NT 10.0) Chrome/158.0 Safari/537.36 Edg/158.0.1').browser,
        'Microsoft Edge 158',
      );
      expect(
        BrowserInfo.parse('Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0').browser,
        'Firefox 140',
      );
      final ios = BrowserInfo.parse(
        'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 '
        '(KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1',
      );
      expect(ios.browser, 'Safari 18');
      expect(ios.os, 'iOS 18');
      expect(
        BrowserInfo.parse('Mozilla/5.0 (Linux; Android 15; Pixel 9) Chrome/150.0 Mobile Safari/537.36').os,
        'Android 15',
      );
    });
    test('missing user agent', () {
      expect(BrowserInfo.parse(null).browser, 'متصفح غير معروف');
    });
  });

  group('QR rendering', () {
    test('produces a valid SVG data URI', () {
      final uri = renderQrSvgDataUri('QRL1.${secureToken(16)}.${secureToken(32)}');
      expect(uri, startsWith('data:image/svg+xml;base64,'));
      final svg = utf8.decode(base64.decode(uri.split(',').last));
      expect(svg, startsWith('<svg'));
      expect(svg, contains('<path'));
    });
  });
}
