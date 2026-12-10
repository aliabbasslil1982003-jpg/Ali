/// Time source abstraction.
///
/// Every time-dependent decision in the server (QR expiry, token lifetime,
/// rate-limit windows, lockouts) reads time through a [Clock]. Production uses
/// [SystemClock]; tests inject a [FakeClock] so expiry scenarios can be tested
/// deterministically without sleeping.
abstract class Clock {
  DateTime now();

  int nowMs() => now().millisecondsSinceEpoch;
}

class SystemClock extends Clock {
  @override
  DateTime now() => DateTime.now().toUtc();
}

class FakeClock extends Clock {
  FakeClock([DateTime? start])
    : _now = (start ?? DateTime.utc(2026, 1, 1, 12)).toUtc();

  DateTime _now;

  @override
  DateTime now() => _now;

  void advance(Duration d) => _now = _now.add(d);
}
