import 'dart:collection';

import '../core/clock.dart';

class RateLimitDecision {
  const RateLimitDecision(this.allowed, this.retryAfter, this.remaining);

  final bool allowed;
  final Duration retryAfter;
  final int remaining;
}

/// Sliding-window-log rate limiter.
///
/// For every key (for example `login:192.168.1.7`) it remembers the timestamps
/// of the requests made inside the last [window]. A request is allowed only if
/// fewer than [limit] requests were made in that window. Unlike a fixed window,
/// this cannot be bypassed by bursting at a window boundary.
class SlidingWindowRateLimiter {
  SlidingWindowRateLimiter({
    required this.name,
    required this.limit,
    required this.window,
    required this.clock,
  });

  final String name;
  final int limit;
  final Duration window;
  final Clock clock;

  final _hits = <String, ListQueue<int>>{};

  RateLimitDecision hit(String key) {
    final now = clock.nowMs();
    final q = _hits.putIfAbsent(key, ListQueue<int>.new);
    _evict(q, now);
    if (q.length >= limit) {
      final retryMs = q.first + window.inMilliseconds - now;
      return RateLimitDecision(false, Duration(milliseconds: retryMs), 0);
    }
    q.addLast(now);
    return RateLimitDecision(true, Duration.zero, limit - q.length);
  }

  void _evict(ListQueue<int> q, int now) {
    final cutoff = now - window.inMilliseconds;
    while (q.isNotEmpty && q.first <= cutoff) {
      q.removeFirst();
    }
  }

  /// Drops empty buckets so memory does not grow with the number of clients.
  void prune() {
    final now = clock.nowMs();
    _hits.removeWhere((_, q) {
      _evict(q, now);
      return q.isEmpty;
    });
  }

  int get trackedKeys => _hits.length;
}

/// Named limiters for the sensitive operations of the system.
class RateLimiters {
  RateLimiters(Clock clock, {double scale = 1})
    : createSession = SlidingWindowRateLimiter(
        name: 'create_session',
        limit: (12 * scale).ceil(),
        window: const Duration(minutes: 1),
        clock: clock,
      ),
      login = SlidingWindowRateLimiter(
        name: 'login',
        limit: (10 * scale).ceil(),
        window: const Duration(minutes: 1),
        clock: clock,
      ),
      scan = SlidingWindowRateLimiter(
        name: 'scan',
        limit: (20 * scale).ceil(),
        window: const Duration(minutes: 1),
        clock: clock,
      ),
      decision = SlidingWindowRateLimiter(
        name: 'decision',
        limit: (20 * scale).ceil(),
        window: const Duration(minutes: 1),
        clock: clock,
      ),
      redeem = SlidingWindowRateLimiter(
        name: 'redeem',
        limit: (20 * scale).ceil(),
        window: const Duration(minutes: 1),
        clock: clock,
      ),
      polling = SlidingWindowRateLimiter(
        name: 'polling',
        limit: (180 * scale).ceil(),
        window: const Duration(minutes: 1),
        clock: clock,
      );

  final SlidingWindowRateLimiter createSession;
  final SlidingWindowRateLimiter login;
  final SlidingWindowRateLimiter scan;
  final SlidingWindowRateLimiter decision;
  final SlidingWindowRateLimiter redeem;
  final SlidingWindowRateLimiter polling;

  List<SlidingWindowRateLimiter> get all => [
    createSession,
    login,
    scan,
    decision,
    redeem,
    polling,
  ];

  void prune() {
    for (final l in all) {
      l.prune();
    }
  }
}
