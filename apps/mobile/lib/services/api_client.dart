import 'dart:convert';
import 'package:http/http.dart' as http;

/// REST API client for ZYRO Connect backend.
/// On Android emulator use http://10.0.2.2:4000; on iOS simulator use http://localhost:4000.
class ZyroApiClient {
  final String baseUrl;
  String? accessToken;

  ZyroApiClient({this.baseUrl = 'http://10.0.2.2:4000'});

  Map<String, String> get _headers => {
        'Content-Type': 'application/json',
        if (accessToken != null) 'Authorization': 'Bearer $accessToken',
      };

  Future<Map<String, dynamic>> requestOtp(String countryCode, String phone) async {
    final res = await http.post(
      Uri.parse('$baseUrl/api/auth/otp/request'),
      headers: _headers,
      body: jsonEncode({'countryCode': countryCode, 'phone': phone}),
    );
    if (res.statusCode >= 400) {
      throw Exception('OTP request failed (${res.statusCode}): ${res.body}');
    }
    return jsonDecode(res.body) as Map<String, dynamic>;
  }

  Future<Map<String, dynamic>> verifyOtp({
    required String countryCode,
    required String phone,
    required String otp,
    String? username,
    String? displayName,
    String deviceName = 'ZYRO Flutter Mobile',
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
        'deviceName': deviceName,
        'deviceType': 'ANDROID',
      }),
    );
    if (res.statusCode >= 400) {
      throw Exception('OTP verify failed (${res.statusCode}): ${res.body}');
    }
    final data = jsonDecode(res.body) as Map<String, dynamic>;
    accessToken = data['accessToken'] as String?;
    return data;
  }

  Future<List<dynamic>> listConversations() async {
    final res = await http.get(
      Uri.parse('$baseUrl/api/conversations'),
      headers: _headers,
    );
    if (res.statusCode >= 400) throw Exception('Failed to load conversations');
    return jsonDecode(res.body) as List<dynamic>;
  }

  Future<List<dynamic>> listStatuses() async {
    final res = await http.get(
      Uri.parse('$baseUrl/api/social/statuses'),
      headers: _headers,
    );
    if (res.statusCode >= 400) throw Exception('Failed to load statuses');
    return jsonDecode(res.body) as List<dynamic>;
  }

  Future<List<dynamic>> listChannels() async {
    final res = await http.get(
      Uri.parse('$baseUrl/api/social/channels'),
      headers: _headers,
    );
    if (res.statusCode >= 400) throw Exception('Failed to load channels');
    return jsonDecode(res.body) as List<dynamic>;
  }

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
    if (res.statusCode >= 400) throw Exception('AI request failed: ${res.body}');
    return jsonDecode(res.body) as Map<String, dynamic>;
  }
}
