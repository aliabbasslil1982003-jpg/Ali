import 'dart:convert';

import 'package:qr/qr.dart';

/// Renders [data] as a QR code in SVG format.
///
/// The QR is generated on the server so the web page does not need any third
/// party script (keeps a strict Content-Security-Policy with `script-src
/// 'self'`). Consecutive dark modules of a row are merged into one path
/// segment to keep the SVG small.
String renderQrSvg(String data, {int quietZone = 4}) {
  final code = QrCode.fromData(
    data: data,
    errorCorrectLevel: QrErrorCorrectLevel.M,
  );
  final image = QrImage(code);
  final n = image.moduleCount;
  final size = n + quietZone * 2;
  final path = StringBuffer();
  for (var y = 0; y < n; y++) {
    var x = 0;
    while (x < n) {
      if (!image.isDark(y, x)) {
        x++;
        continue;
      }
      final start = x;
      while (x < n && image.isDark(y, x)) {
        x++;
      }
      path.write('M${start + quietZone} ${y + quietZone}h${x - start}v1H${start + quietZone}z');
    }
  }
  return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 $size $size" '
      'shape-rendering="crispEdges"><rect width="$size" height="$size" fill="#ffffff"/>'
      '<path fill="#0a1628" d="$path"/></svg>';
}

String renderQrSvgDataUri(String data) =>
    'data:image/svg+xml;base64,${base64.encode(utf8.encode(renderQrSvg(data)))}';
