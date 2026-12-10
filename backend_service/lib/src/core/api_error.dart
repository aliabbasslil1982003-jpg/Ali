/// An error that is safe to return to the client.
///
/// [code] is a stable machine-readable identifier that the mobile app and the
/// web page map to their own messages. [message] is a human readable Arabic
/// description. Internal details (stack traces, SQL) are never included.
class ApiError implements Exception {
  const ApiError(
    this.status,
    this.code,
    this.message, {
    this.retryAfter,
    this.extra,
  });

  final int status;
  final String code;
  final String message;
  final Duration? retryAfter;

  /// Extra non-sensitive context, e.g. the current state of a session.
  final Map<String, Object?>? extra;

  ApiError withExtra(Map<String, Object?> extra) =>
      ApiError(status, code, message, retryAfter: retryAfter, extra: extra);

  Map<String, Object?> toJson() => {
    'error': {
      'code': code,
      'message': message,
      if (retryAfter != null) 'retryAfterSeconds': retryAfter!.inSeconds + 1,
      ...?extra,
    },
  };

  @override
  String toString() => 'ApiError($status, $code)';

  // ---- Common errors ------------------------------------------------------

  static const badRequest = ApiError(400, 'bad_request', 'طلب غير صالح.');
  static const invalidQr = ApiError(
    400,
    'invalid_qr',
    'رمز QR غير صالح أو لا يخص هذا النظام.',
  );
  static const unauthorized = ApiError(
    401,
    'unauthorized',
    'يجب تسجيل الدخول أولاً.',
  );
  static const invalidCredentials = ApiError(
    401,
    'invalid_credentials',
    'اسم المستخدم أو كلمة المرور غير صحيحة.',
  );
  static const forbiddenBrowser = ApiError(
    403,
    'invalid_browser_token',
    'هذه الجلسة لا تخص هذا المتصفح.',
  );
  static const notSessionOwner = ApiError(
    403,
    'not_session_owner',
    'هذا الطلب مرتبط بجهاز آخر قام بمسحه.',
  );
  static const invalidTicket = ApiError(
    403,
    'invalid_ticket',
    'تذكرة الموافقة غير صالحة.',
  );
  static const originMismatch = ApiError(
    403,
    'origin_mismatch',
    'مصدر الطلب غير موثوق.',
  );
  static const sessionNotFound = ApiError(
    404,
    'session_not_found',
    'جلسة تسجيل الدخول غير موجودة.',
  );
  static const notFound = ApiError(404, 'not_found', 'المورد غير موجود.');
  static const qrAlreadyUsed = ApiError(
    409,
    'qr_already_used',
    'تم استخدام هذا الرمز مسبقاً ولا يمكن إعادة استخدامه.',
  );
  static const decisionAlreadyMade = ApiError(
    409,
    'decision_already_made',
    'تم اتخاذ قرار بشأن هذا الطلب مسبقاً.',
  );
  static const notScanned = ApiError(
    409,
    'not_scanned',
    'لم يتم مسح الرمز بعد.',
  );
  static const alreadyRedeemed = ApiError(
    409,
    'already_redeemed',
    'تم استهلاك هذه الموافقة مسبقاً.',
  );
  static const notApproved = ApiError(
    409,
    'not_approved',
    'لم تتم الموافقة على هذه الجلسة.',
  );
  static const sessionClosed = ApiError(
    409,
    'session_closed',
    'هذه الجلسة مغلقة.',
  );
  static const sessionExpired = ApiError(
    410,
    'session_expired',
    'انتهت صلاحية رمز تسجيل الدخول.',
  );
  static const sessionCancelled = ApiError(
    410,
    'session_cancelled',
    'ألغى المتصفح طلب تسجيل الدخول.',
  );
  static const payloadTooLarge = ApiError(
    413,
    'payload_too_large',
    'حجم الطلب كبير جداً.',
  );
  static const unsupportedMediaType = ApiError(
    415,
    'unsupported_media_type',
    'يجب إرسال البيانات بصيغة JSON.',
  );
  static const matchCodeMismatch = ApiError(
    422,
    'match_code_mismatch',
    'الرقم المختار لا يطابق الرقم الظاهر في المتصفح، تم رفض الطلب حمايةً لحسابك.',
  );

  static ApiError rateLimited(Duration retryAfter) => ApiError(
    429,
    'rate_limited',
    'عدد كبير من المحاولات، يرجى الانتظار قليلاً.',
    retryAfter: retryAfter,
  );

  static ApiError accountLocked(Duration retryAfter) => ApiError(
    423,
    'account_locked',
    'تم قفل الحساب مؤقتاً بسبب محاولات دخول فاشلة متكررة.',
    retryAfter: retryAfter,
  );
}
