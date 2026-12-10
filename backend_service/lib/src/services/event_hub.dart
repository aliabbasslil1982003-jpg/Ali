import 'dart:async';

/// In-process publish/subscribe channel used to push session state changes to
/// the waiting browser (via Server-Sent Events) the moment the phone acts,
/// instead of making the browser poll aggressively.
class SessionEventHub {
  final _subscribers = <String, Set<StreamController<String>>>{};

  /// Subscribe to state changes of a single session. The value is the new
  /// status; listeners re-read the full state from the service.
  Stream<String> subscribe(String sessionId) {
    late StreamController<String> controller;
    controller = StreamController<String>(
      onCancel: () {
        final set = _subscribers[sessionId];
        set?.remove(controller);
        if (set != null && set.isEmpty) _subscribers.remove(sessionId);
      },
    );
    _subscribers.putIfAbsent(sessionId, () => {}).add(controller);
    return controller.stream;
  }

  void publish(String sessionId, String status) {
    final set = _subscribers[sessionId];
    if (set == null) return;
    for (final c in set.toList()) {
      if (!c.isClosed) c.add(status);
    }
  }

  int get activeSubscriptions =>
      _subscribers.values.fold(0, (sum, s) => sum + s.length);
}
