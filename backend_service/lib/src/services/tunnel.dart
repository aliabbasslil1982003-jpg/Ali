import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

/// Publishes the local server on the internet through an OUTBOUND HTTPS
/// tunnel, so a phone on ANY network — another Wi-Fi or mobile data
/// (4G/5G) — can reach it. No account, port forwarding, fixed IP or firewall
/// change is needed, because the connection is opened from this PC.
///
/// Providers (tried in this order in `auto` mode):
/// * `cloudflared` — Cloudflare quick tunnel: `https://<random>.trycloudflare.com`.
///   The `cloudflared` executable is looked up in `tools/`, next to the
///   server and on the PATH.
/// * `ssh` — localhost.run through the OpenSSH client that ships with
///   Windows 10/11: `https://<random>.lhr.life`.
///
/// The address is announced only after the server has reached ITSELF
/// through it and recognised its own server id, so a login QR never carries
/// a dead address. When the tunnel drops it is restarted automatically and
/// the new address is announced.
class PublicTunnel {
  PublicTunnel({
    required this.localPort,
    required this.serverId,
    this.mode = 'auto',
    this.localHttps = false,
    this.onChange,
    this.log,
    this.knownHostsFile,
    List<String>? searchDirs,
    this.searchPath = true,
    this.verifyTimeout = const Duration(seconds: 90),
    this.checkEvery = const Duration(seconds: 60),
  }) : searchDirs = searchDirs ?? defaultSearchDirs();

  final int localPort;
  final String serverId;

  /// `auto`, `cloudflared` or `ssh`.
  final String mode;
  final bool localHttps;

  /// Called with the verified public URL, or null when it is lost.
  final void Function(String? url)? onChange;
  final void Function(String line)? log;

  /// Private known_hosts file for the ssh provider (the user's own
  /// ~/.ssh/known_hosts is never modified).
  final String? knownHostsFile;
  final List<String> searchDirs;

  /// Also look on the PATH (and in Windows' OpenSSH folder).
  final bool searchPath;
  final Duration verifyTimeout;
  final Duration checkEvery;

  String? _url;
  String? _provider;
  Process? _process;
  Timer? _monitor;
  bool _closed = false;
  bool _running = false;
  int _attempt = 0;

  /// Verified public URL (null while starting or when unavailable).
  String? get url => _url;

  /// Provider currently in use (`cloudflared` / `ssh`).
  String? get provider => _provider;

  // Public tunnel addresses printed by the providers. The providers' own
  // service hosts (api.trycloudflare.com, admin.localhost.run, docs) are
  // deliberately not matched.
  static final _urlPattern = RegExp(
    r'https://(?!api\.)[a-z0-9-]+\.trycloudflare\.com|https://[a-z0-9-]+\.lhr\.life',
    caseSensitive: false,
  );

  /// Extracts a tunnel URL from one line of provider output.
  static String? parseUrl(String text) =>
      _urlPattern.firstMatch(text)?.group(0)?.toLowerCase();

  static List<String> defaultSearchDirs() {
    final sep = Platform.pathSeparator;
    final cwd = Directory.current;
    final exeDir = File(Platform.resolvedExecutable).parent;
    return [
      '${cwd.path}${sep}tools',
      '${cwd.parent.path}${sep}tools',
      exeDir.path,
      '${exeDir.path}${sep}tools',
    ];
  }

  /// Full path of [name] in [searchDirs] or on the PATH, or null.
  String? findExecutable(String name) {
    final sep = Platform.pathSeparator;
    final file = Platform.isWindows && !name.endsWith('.exe') ? '$name.exe' : name;
    final dirs = [
      ...searchDirs,
      if (searchPath)
        ...(Platform.environment['PATH'] ?? '').split(Platform.isWindows ? ';' : ':'),
      if (searchPath && Platform.isWindows && name == 'ssh') r'C:\Windows\System32\OpenSSH',
    ];
    for (final d in dirs) {
      if (d.trim().isEmpty) continue;
      final f = File('${d.trim()}$sep$file');
      if (f.existsSync()) return f.path;
    }
    return null;
  }

  /// The command to run, or null when no provider is available.
  ({String provider, String exe, List<String> args})? command() {
    if (mode == 'auto' || mode == 'cloudflared') {
      final exe = findExecutable('cloudflared');
      if (exe != null) {
        final scheme = localHttps ? 'https' : 'http';
        return (
          provider: 'cloudflared',
          exe: exe,
          args: [
            'tunnel',
            '--no-autoupdate',
            '--url',
            '$scheme://localhost:$localPort',
            if (localHttps) '--no-tls-verify',
          ],
        );
      }
      if (mode == 'cloudflared') return null;
    }
    // localhost.run forwards plain HTTP to the local port.
    if ((mode == 'auto' || mode == 'ssh') && !localHttps) {
      final exe = findExecutable('ssh');
      if (exe != null) {
        return (
          provider: 'ssh',
          exe: exe,
          args: [
            '-T',
            '-o', 'BatchMode=yes',
            '-o', 'StrictHostKeyChecking=accept-new',
            if (knownHostsFile != null) ...['-o', 'UserKnownHostsFile=$knownHostsFile'],
            '-o', 'ServerAliveInterval=20',
            '-o', 'ServerAliveCountMax=3',
            '-o', 'ExitOnForwardFailure=yes',
            '-R', '80:localhost:$localPort',
            'nokey@localhost.run',
          ],
        );
      }
    }
    return null;
  }

  /// Starts the tunnel in the background (returns immediately).
  void start() {
    if (_running || _closed) return;
    _running = true;
    unawaited(_loop());
  }

  Future<void> _loop() async {
    while (!_closed) {
      final cmd = command();
      if (cmd == null) {
        log?.call(
          '[INTERNET] No tunnel tool found (cloudflared or ssh). The server works on the '
          'local network only. Put cloudflared.exe in the "tools" folder to enable access '
          'from any network.',
        );
        break;
      }
      _provider = cmd.provider;
      _attempt++;
      try {
        await _runOnce(cmd.exe, cmd.args);
      } catch (e) {
        log?.call('[INTERNET] ${cmd.provider} failed to start: $e');
      }
      _setUrl(null);
      if (_closed) break;
      final wait = Duration(seconds: min(60, 5 * _attempt));
      log?.call('[INTERNET] Tunnel stopped; restarting in ${wait.inSeconds}s...');
      await Future<void>.delayed(wait);
    }
    _running = false;
  }

  Future<void> _runOnce(String exe, List<String> args) async {
    log?.call('[INTERNET] Opening a public HTTPS tunnel with ${_provider!}...');
    final p = await Process.start(exe, args, runInShell: false);
    _process = p;
    String? candidate;
    void onLine(String line) {
      final found = parseUrl(line);
      if (found != null && found != candidate) {
        candidate = found;
        unawaited(_verifyAndAnnounce(found, p));
      }
    }

    final subs = [
      p.stdout.transform(utf8.decoder).transform(const LineSplitter()).listen(onLine),
      p.stderr.transform(utf8.decoder).transform(const LineSplitter()).listen(onLine),
    ];
    // Close stdin so ssh never waits for input.
    unawaited(p.stdin.close().catchError((_) {}));
    final code = await p.exitCode;
    for (final s in subs) {
      await s.cancel();
    }
    _monitor?.cancel();
    _process = null;
    if (!_closed) log?.call('[INTERNET] ${_provider!} exited with code $code');
  }

  /// Waits until the server answers through [url] with its own id, then
  /// announces it and keeps checking it.
  Future<void> _verifyAndAnnounce(String url, Process p) async {
    final deadline = DateTime.now().add(verifyTimeout);
    while (!_closed && identical(_process, p) && DateTime.now().isBefore(deadline)) {
      if (await isOurServer(url)) {
        _attempt = 0;
        _setUrl(url);
        _startMonitor(url, p);
        return;
      }
      await Future<void>.delayed(const Duration(seconds: 3));
    }
    if (!_closed && identical(_process, p)) {
      log?.call('[INTERNET] $url did not become reachable; restarting the tunnel.');
      p.kill();
    }
  }

  void _startMonitor(String url, Process p) {
    _monitor?.cancel();
    var failures = 0;
    _monitor = Timer.periodic(checkEvery, (_) async {
      if (_closed || !identical(_process, p)) return;
      if (await isOurServer(url)) {
        failures = 0;
        if (_url == null) _setUrl(url);
      } else if (++failures >= 3) {
        log?.call('[INTERNET] $url stopped answering; restarting the tunnel.');
        p.kill();
      }
    });
  }

  /// True when [url] reaches THIS server (same server id).
  Future<bool> isOurServer(String url) async {
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 10);
    try {
      final req = await client
          .getUrl(Uri.parse('$url/api/v1/health'))
          .timeout(const Duration(seconds: 10));
      final res = await req.close().timeout(const Duration(seconds: 10));
      if (res.statusCode != 200) {
        await res.drain<void>();
        return false;
      }
      final body = await res.transform(utf8.decoder).join().timeout(const Duration(seconds: 10));
      final json = jsonDecode(body);
      return json is Map && json['serverId'] == serverId;
    } catch (_) {
      return false;
    } finally {
      client.close(force: true);
    }
  }

  void _setUrl(String? url) {
    if (url == _url) return;
    _url = url;
    if (url != null) {
      log?.call('[INTERNET] Public address: $url  (phones on ANY network, mobile data included)');
    } else {
      log?.call('[INTERNET] Public address unavailable (local network only for now).');
    }
    onChange?.call(url);
  }

  Future<void> close() async {
    _closed = true;
    _monitor?.cancel();
    _process?.kill();
    _process = null;
    _url = null;
  }
}
