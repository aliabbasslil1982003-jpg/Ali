/// Minimal User-Agent parser used to show the phone *which* browser and
/// operating system is asking to log in. This information is advisory: it is
/// supplied by the browser and can be spoofed, so it is never used for a
/// security decision — only to help the user notice unexpected requests.
class BrowserInfo {
  const BrowserInfo(this.browser, this.os);

  final String browser;
  final String os;

  static BrowserInfo parse(String? ua) {
    if (ua == null || ua.trim().isEmpty) {
      return const BrowserInfo('متصفح غير معروف', 'نظام غير معروف');
    }
    return BrowserInfo(_browser(ua), _os(ua));
  }

  static String _browser(String ua) {
    String withVersion(String name, RegExp re) {
      final m = re.firstMatch(ua);
      if (m == null) return name;
      final major = m.group(1)!.split('.').first;
      return '$name $major';
    }

    if (ua.contains('Edg/')) {
      return withVersion('Microsoft Edge', RegExp(r'Edg/([\d.]+)'));
    }
    if (ua.contains('OPR/')) return withVersion('Opera', RegExp(r'OPR/([\d.]+)'));
    if (ua.contains('SamsungBrowser/')) {
      return withVersion('Samsung Internet', RegExp(r'SamsungBrowser/([\d.]+)'));
    }
    if (ua.contains('Firefox/')) {
      return withVersion('Firefox', RegExp(r'Firefox/([\d.]+)'));
    }
    if (ua.contains('Chrome/')) {
      return withVersion('Google Chrome', RegExp(r'Chrome/([\d.]+)'));
    }
    if (ua.contains('Safari/') && ua.contains('Version/')) {
      return withVersion('Safari', RegExp(r'Version/([\d.]+)'));
    }
    if (ua.toLowerCase().contains('curl')) return 'cURL';
    if (ua.toLowerCase().contains('dart')) return 'Dart HTTP Client';
    return 'متصفح غير معروف';
  }

  static String _os(String ua) {
    if (ua.contains('Windows NT 10.0')) return 'Windows 10/11';
    if (ua.contains('Windows NT')) return 'Windows';
    final android = RegExp(r'Android ([\d.]+)').firstMatch(ua);
    if (android != null) return 'Android ${android.group(1)}';
    if (ua.contains('iPhone') || ua.contains('iPad')) {
      final m = RegExp(r'OS (\d+)[_\d]*').firstMatch(ua);
      return m == null ? 'iOS' : 'iOS ${m.group(1)}';
    }
    if (ua.contains('Mac OS X')) return 'macOS';
    if (ua.contains('CrOS')) return 'ChromeOS';
    if (ua.contains('Linux')) return 'Linux';
    return 'نظام غير معروف';
  }
}
