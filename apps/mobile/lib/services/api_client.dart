import 'dart:convert';
import 'package:http/http.dart' as http;

/// REST API client for ZYRO Connect V2 backend (Android & iOS).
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
      throw Exception('$label failed: $msg');
    }
    return decoded is Map<String, dynamic> ? decoded : {'data': decoded};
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
