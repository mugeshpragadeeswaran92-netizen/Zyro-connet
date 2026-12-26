import 'dart:convert';
import 'package:http/http.dart' as http;

/// Typed API error distinguishing retryable transient failures from permanent rejections.
class ZyroApiException implements Exception {
  final int? statusCode;
  final String message;
  final bool isTransient;
  final bool isStaleEpoch;

  const ZyroApiException({
    this.statusCode,
    required this.message,
    required this.isTransient,
    this.isStaleEpoch = false,
  });

  static bool isTransientStatus(int status) =>
      status == 408 || status == 429 || status == 500 || status == 502 || status == 503 || status == 504;

  static bool looksLikeStaleEpoch(int status, String message) {
    if (status != 400 && status != 409) return false;
    final lower = message.toLowerCase();
    return lower.contains('epoch') || lower.contains('rotate and re-encrypt');
  }

  @override
  String toString() => 'ZyroApiException(status=$statusCode, transient=$isTransient): $message';
}

/// REST API client for ZYRO Connect V2.3 backend (Android & iOS).
/// On Android emulator use http://10.0.2.2:4000; on iOS simulator use http://localhost:4000.
/// Production deployments MUST pass an HTTPS baseUrl.
class ZyroApiClient {
  final String baseUrl;
  String? accessToken;
  String? refreshToken;
  String? deviceId;

  ZyroApiClient({this.baseUrl = 'http://10.0.2.2:4000'});

  Map<String, String> get _headers => {
        'Content-Type': 'application/json',
        if (accessToken != null) 'Authorization': 'Bearer $accessToken',
      };

  void _storeAuth(Map<String, dynamic> data) {
    accessToken = data['accessToken'] as String?;
    refreshToken = data['refreshToken'] as String?;
    deviceId = data['deviceId'] as String?;
  }

  void clearSession() {
    accessToken = null;
    refreshToken = null;
    deviceId = null;
  }

  Future<Map<String, dynamic>> _parseJson(http.Response res, String label) async {
    final decoded = res.body.isNotEmpty ? jsonDecode(res.body) : {};
    if (res.statusCode >= 400) {
      final msg = decoded is Map && decoded['message'] != null
          ? decoded['message'].toString()
          : 'HTTP ${res.statusCode}';
      throw ZyroApiException(
        statusCode: res.statusCode,
        message: '$label failed: $msg',
        isTransient: ZyroApiException.isTransientStatus(res.statusCode),
        isStaleEpoch: ZyroApiException.looksLikeStaleEpoch(res.statusCode, msg),
      );
    }
    return decoded is Map<String, dynamic> ? decoded : {'data': decoded};
  }

  /// Validates that a server message ACK echoes matching id, conversationId, and clientMessageId.
  static void validateMessageAck(
    Map<String, dynamic> ack, {
    required String expectedConversationId,
    required String expectedClientMessageId,
  }) {
    final id = ack['id']?.toString() ?? '';
    final cid = ack['clientMessageId']?.toString() ?? '';
    final convId = ack['conversationId']?.toString() ?? '';
    if (id.isEmpty) {
      throw const ZyroApiException(message: 'Invalid server ACK: missing message id.', isTransient: true);
    }
    if (cid != expectedClientMessageId) {
      throw const ZyroApiException(
        message: 'Invalid server ACK: clientMessageId mismatch.',
        isTransient: false,
      );
    }
    if (convId != expectedConversationId) {
      throw const ZyroApiException(
        message: 'Invalid server ACK: conversationId mismatch.',
        isTransient: false,
      );
    }
  }

  // --- Auth & Devices ---
  Future<Map<String, dynamic>> requestOtp(String countryCode, String phone) async {
    final res = await http.post(
      Uri.parse('$baseUrl/api/auth/otp/request'),
      headers: _headers,
      body: jsonEncode({'countryCode': countryCode, 'phone': phone}),
    );
    return _parseJson(res, 'OTP request');
  }

  Future<Map<String, dynamic>> verifyOtp({
    required String countryCode,
    required String phone,
    required String otp,
    String? username,
    String? displayName,
    String? identityKeyPub,
    String deviceName = 'ZYRO Flutter Mobile',
    String deviceType = 'ANDROID',
  }) async {
    final res = await http.post(
      Uri.parse('$baseUrl/api/auth/otp/verify'),
      headers: _headers,
      body: jsonEncode({
        'countryCode': countryCode,
        'phone': phone,
        'otp': otp,
        if (username != null && username.isNotEmpty) 'username': username,
        if (displayName != null && displayName.isNotEmpty) 'displayName': displayName,
        if (identityKeyPub != null) 'identityKeyPub': identityKeyPub,
        'deviceName': deviceName,
        'deviceType': deviceType,
      }),
    );
    final data = await _parseJson(res, 'OTP verify');
    _storeAuth(data);
    return data;
  }

  Future<Map<String, dynamic>> registerEmail({
    required String email,
    required String password,
    required String username,
    required String displayName,
    String deviceType = 'ANDROID',
  }) async {
    final res = await http.post(
      Uri.parse('$baseUrl/api/auth/register'),
      headers: _headers,
      body: jsonEncode({
        'email': email,
        'password': password,
        'username': username,
        'displayName': displayName,
        'deviceName': 'ZYRO Flutter Mobile',
        'deviceType': deviceType,
      }),
    );
    final data = await _parseJson(res, 'Registration');
    _storeAuth(data);
    return data;
  }

  Future<Map<String, dynamic>> loginEmail({
    required String email,
    required String password,
  }) async {
    final res = await http.post(
      Uri.parse('$baseUrl/api/auth/login'),
      headers: _headers,
      body: jsonEncode({
        'email': email,
        'password': password,
        'deviceName': 'ZYRO Flutter Mobile',
      }),
    );
    final data = await _parseJson(res, 'Login');
    _storeAuth(data);
    return data;
  }

  Future<void> logout() async {
    if (accessToken != null) {
      await http.post(Uri.parse('$baseUrl/api/auth/logout'), headers: _headers);
    }
    clearSession();
  }

  Future<List<dynamic>> listDevices() async {
    final res = await http.get(Uri.parse('$baseUrl/api/auth/devices'), headers: _headers);
    if (res.statusCode >= 400) throw Exception('Failed to load devices');
    return jsonDecode(res.body) as List<dynamic>;
  }

  Future<void> revokeDevice(String id) async {
    final res = await http.delete(Uri.parse('$baseUrl/api/auth/devices/$id'), headers: _headers);
    if (res.statusCode >= 400) throw Exception('Failed to revoke device');
  }

  // --- Messaging & Groups ---
  Future<List<dynamic>> listConversations() async {
    final res = await http.get(Uri.parse('$baseUrl/api/conversations'), headers: _headers);
    if (res.statusCode >= 400) throw Exception('Failed to load conversations');
    return jsonDecode(res.body) as List<dynamic>;
  }

  Future<List<dynamic>> getMessages(String conversationId) async {
    final res = await http.get(
      Uri.parse('$baseUrl/api/conversations/$conversationId/messages'),
      headers: _headers,
    );
    if (res.statusCode >= 400) throw Exception('Failed to load messages');
    return jsonDecode(res.body) as List<dynamic>;
  }

  Future<Map<String, dynamic>> getConversationPolicy(String conversationId) async {
    final res = await http.get(
      Uri.parse('$baseUrl/api/pqc/conversations/$conversationId/policy'),
      headers: _headers,
    );
    if (res.statusCode >= 400) {
      return {'securityProfile': 'HYBRID_PQ_PREFERRED', 'minSecurityRank': 200};
    }
    return jsonDecode(res.body) as Map<String, dynamic>;
  }

  Future<Map<String, dynamic>> createGroup(String title, List<String> memberIds) async {
    final res = await http.post(
      Uri.parse('$baseUrl/api/conversations/group'),
      headers: _headers,
      body: jsonEncode({'title': title, 'memberIds': memberIds}),
    );
    return _parseJson(res, 'Create group');
  }

  Future<List<dynamic>> getCallHistory() async {
    final res = await http.get(Uri.parse('$baseUrl/api/conversations/calls/history'), headers: _headers);
    if (res.statusCode >= 400) throw Exception('Failed to load call history');
    return jsonDecode(res.body) as List<dynamic>;
  }

  // --- Contacts, Notifications & Settings ---
  Future<List<dynamic>> searchUsers(String query) async {
    final res = await http.get(
      Uri.parse('$baseUrl/api/users/search?q=${Uri.encodeComponent(query)}'),
      headers: _headers,
    );
    if (res.statusCode >= 400) throw Exception('User search failed');
    return jsonDecode(res.body) as List<dynamic>;
  }

  Future<List<dynamic>> getNotifications() async {
    final res = await http.get(Uri.parse('$baseUrl/api/users/notifications'), headers: _headers);
    if (res.statusCode >= 400) throw Exception('Failed to load notifications');
    return jsonDecode(res.body) as List<dynamic>;
  }

  Future<Map<String, dynamic>> getMyProfile() async {
    final res = await http.get(Uri.parse('$baseUrl/api/users/me'), headers: _headers);
    return _parseJson(res, 'Profile');
  }

  Future<Map<String, dynamic>> updatePrivacy(Map<String, dynamic> prefs) async {
    final res = await http.put(
      Uri.parse('$baseUrl/api/users/me/privacy'),
      headers: _headers,
      body: jsonEncode(prefs),
    );
    return _parseJson(res, 'Update privacy');
  }

  // --- Social: Status, Communities & Channels ---
  Future<List<dynamic>> listStatuses() async {
    final res = await http.get(Uri.parse('$baseUrl/api/social/statuses'), headers: _headers);
    if (res.statusCode >= 400) throw Exception('Failed to load statuses');
    return jsonDecode(res.body) as List<dynamic>;
  }

  Future<Map<String, dynamic>> createStatus(String content, {String visibility = 'ALL'}) async {
    final res = await http.post(
      Uri.parse('$baseUrl/api/social/statuses'),
      headers: _headers,
      body: jsonEncode({'content': content, 'visibility': visibility}),
    );
    return _parseJson(res, 'Create status');
  }

  Future<List<dynamic>> listCommunities() async {
    final res = await http.get(Uri.parse('$baseUrl/api/social/communities'), headers: _headers);
    if (res.statusCode >= 400) throw Exception('Failed to load communities');
    return jsonDecode(res.body) as List<dynamic>;
  }

  Future<List<dynamic>> listChannels() async {
    final res = await http.get(Uri.parse('$baseUrl/api/social/channels'), headers: _headers);
    if (res.statusCode >= 400) throw Exception('Failed to load channels');
    return jsonDecode(res.body) as List<dynamic>;
  }

  // --- V2.2 Encrypted Messaging, Key Management & Receipts ---
  Future<Map<String, dynamic>> updateDeviceKey({
    required String identityKeyPub,
    String? signingKeyPub,
    String? registrationProof,
  }) async {
    final res = await http.put(
      Uri.parse('$baseUrl/api/users/me/device-key'),
      headers: _headers,
      body: jsonEncode({
        'identityKeyPub': identityKeyPub,
        if (signingKeyPub != null) 'signingKeyPub': signingKeyPub,
        if (registrationProof != null) 'registrationProof': registrationProof,
      }),
    );
    return _parseJson(res, 'Update device key');
  }

  Future<Map<String, dynamic>> sendEncryptedMessage({
    required String conversationId,
    required String clientMessageId,
    required String ciphertext,
    required String iv,
    required String protocol,
    int envelopeVersion = 2,
    String? algorithm,
    int? groupEpoch,
    String type = 'TEXT',
    String? replyToMessageId,
  }) async {
    final res = await http.post(
      Uri.parse('$baseUrl/api/conversations/$conversationId/messages'),
      headers: _headers,
      body: jsonEncode({
        'clientMessageId': clientMessageId,
        'isEncrypted': true,
        'ciphertext': ciphertext,
        'iv': iv,
        'protocol': protocol,
        'envelopeVersion': envelopeVersion,
        if (algorithm != null) 'algorithm': algorithm,
        if (groupEpoch != null) 'groupEpoch': groupEpoch,
        'type': type,
        if (replyToMessageId != null) 'replyToMessageId': replyToMessageId,
      }),
    );
    return _parseJson(res, 'Send message');
  }

  Future<Map<String, dynamic>> distributeGroupKeys({
    required String conversationId,
    required int epoch,
    required String senderPublicKeyJwk,
    required List<Map<String, String>> envelopes,
  }) async {
    final res = await http.post(
      Uri.parse('$baseUrl/api/conversations/$conversationId/keys/distribute'),
      headers: _headers,
      body: jsonEncode({
        'epoch': epoch,
        'senderPublicKeyJwk': senderPublicKeyJwk,
        'envelopes': envelopes,
      }),
    );
    return _parseJson(res, 'Distribute group keys');
  }

  Future<List<dynamic>> getGroupKeys(String conversationId, int epoch) async {
    final res = await http.get(
      Uri.parse('$baseUrl/api/conversations/$conversationId/keys?epoch=$epoch'),
      headers: _headers,
    );
    if (res.statusCode >= 400) throw Exception('Failed to fetch group key envelopes');
    return jsonDecode(res.body) as List<dynamic>;
  }

  Future<void> markConversationRead(String conversationId) async {
    await http.post(
      Uri.parse('$baseUrl/api/conversations/$conversationId/read'),
      headers: _headers,
    );
  }

  Future<Map<String, dynamic>> reactToMessage(String messageId, String emoji) async {
    final res = await http.post(
      Uri.parse('$baseUrl/api/conversations/messages/$messageId/react'),
      headers: _headers,
      body: jsonEncode({'emoji': emoji}),
    );
    return _parseJson(res, 'React');
  }

  Future<void> deleteMessage(String messageId, {bool forEveryone = false}) async {
    final res = await http.delete(
      Uri.parse('$baseUrl/api/conversations/messages/$messageId?forEveryone=$forEveryone'),
      headers: _headers,
    );
    if (res.statusCode >= 400) throw Exception('Failed to delete message');
  }

  Future<Map<String, dynamic>> getIceServers() async {
    final res = await http.get(Uri.parse('$baseUrl/api/rtc/ice-servers'), headers: _headers);
    return _parseJson(res, 'ICE servers');
  }

  // --- ZYRO AI ---
  Future<Map<String, dynamic>> runAiAssist({
    required String prompt,
    required bool explicitConsent,
    String task = 'chat',
  }) async {
    final res = await http.post(
      Uri.parse('$baseUrl/api/ecosystem/ai/assist'),
      headers: _headers,
      body: jsonEncode({
        'task': task,
        'prompt': prompt,
        'explicitConsent': explicitConsent,
      }),
    );
    return _parseJson(res, 'ZYRO AI');
  }
}
