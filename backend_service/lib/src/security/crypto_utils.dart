import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

/// Cryptographically secure random number generator (CSPRNG).
///
/// `Random.secure()` is backed by the operating system's CSPRNG
/// (BCryptGenRandom on Windows, /dev/urandom / getrandom on Linux). It is the
/// ONLY source of randomness used for identifiers and secrets in this server:
/// no sequential numbers, timestamps or `Random()` (which is predictable).
final Random _secureRandom = Random.secure();

Uint8List secureRandomBytes(int length) {
  final bytes = Uint8List(length);
  for (var i = 0; i < length; i++) {
    bytes[i] = _secureRandom.nextInt(256);
  }
  return bytes;
}

/// Returns a URL-safe Base64 token (no padding) carrying [bytes] bytes of
/// entropy. 16 bytes = 128 bits, 32 bytes = 256 bits.
String secureToken([int bytes = 32]) =>
    base64Url.encode(secureRandomBytes(bytes)).replaceAll('=', '');

/// Uniformly distributed secure integer in [min, max).
int secureInt(int min, int max) => min + _secureRandom.nextInt(max - min);

/// Secrets are never stored in plain text: only their SHA-256 digest is kept
/// in the database, so a leaked database does not leak usable tokens.
String sha256Hex(String value) => sha256.convert(utf8.encode(value)).toString();

/// HMAC-SHA256 of [message] keyed with [key], as lowercase hex.
String hmacSha256Hex(String key, String message) =>
    Hmac(sha256, utf8.encode(key)).convert(utf8.encode(message)).toString();

/// Message signed by the server-identity proof (shared with the mobile app).
String serverProofMessage(String serverId, String challenge) =>
    'qr-login-server-proof|$serverId|$challenge';

/// Compares two strings in time that depends only on their length, so an
/// attacker cannot learn how many leading characters of a secret matched.
bool constantTimeEquals(String a, String b) {
  final ab = utf8.encode(a);
  final bb = utf8.encode(b);
  var diff = ab.length ^ bb.length;
  final n = max(ab.length, bb.length);
  for (var i = 0; i < n; i++) {
    final x = i < ab.length ? ab[i] : 0;
    final y = i < bb.length ? bb[i] : 0;
    diff |= x ^ y;
  }
  return diff == 0;
}

/// Shuffles [list] in place using the secure RNG (Fisher–Yates).
void secureShuffle<T>(List<T> list) {
  for (var i = list.length - 1; i > 0; i--) {
    final j = _secureRandom.nextInt(i + 1);
    final tmp = list[i];
    list[i] = list[j];
    list[j] = tmp;
  }
}

/// PBKDF2-HMAC-SHA256 password hashing (RFC 8018).
///
/// Encoded format: `pbkdf2_sha256$<iterations>$<salt_b64>$<hash_b64>`.
class PasswordHasher {
  const PasswordHasher({this.iterations = 120000});

  final int iterations;
  static const _keyLength = 32;

  String hash(String password) {
    final salt = secureRandomBytes(16);
    final dk = pbkdf2(utf8.encode(password), salt, iterations, _keyLength);
    return 'pbkdf2_sha256\$$iterations\$${base64.encode(salt)}\$${base64.encode(dk)}';
  }

  /// Verifies [password] against [encoded] in constant time.
  static bool verify(String password, String encoded) {
    final parts = encoded.split(r'$');
    if (parts.length != 4 || parts[0] != 'pbkdf2_sha256') return false;
    final iterations = int.tryParse(parts[1]);
    if (iterations == null || iterations < 1) return false;
    final salt = base64.decode(parts[2]);
    final expected = base64.decode(parts[3]);
    final actual = pbkdf2(
      utf8.encode(password),
      salt,
      iterations,
      expected.length,
    );
    var diff = 0;
    for (var i = 0; i < expected.length; i++) {
      diff |= expected[i] ^ actual[i];
    }
    return diff == 0;
  }

  static Uint8List pbkdf2(
    List<int> password,
    List<int> salt,
    int iterations,
    int keyLength,
  ) {
    final hmac = Hmac(sha256, password);
    final blocks = (keyLength / 32).ceil();
    final out = BytesBuilder(copy: false);
    for (var i = 1; i <= blocks; i++) {
      final block = Uint8List(salt.length + 4)
        ..setAll(0, salt)
        ..[salt.length] = (i >> 24) & 0xff
        ..[salt.length + 1] = (i >> 16) & 0xff
        ..[salt.length + 2] = (i >> 8) & 0xff
        ..[salt.length + 3] = i & 0xff;
      var u = hmac.convert(block).bytes;
      final t = Uint8List.fromList(u);
      for (var j = 1; j < iterations; j++) {
        u = hmac.convert(u).bytes;
        for (var k = 0; k < t.length; k++) {
          t[k] ^= u[k];
        }
      }
      out.add(t);
    }
    return Uint8List.sublistView(out.toBytes(), 0, keyLength);
  }
}
