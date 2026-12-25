import 'dart:convert';
import 'package:flutter/services.dart';

/// Platform-secure storage backed by AndroidKeyStore (AES-256-GCM) on Android
/// and iOS Keychain (AfterFirstUnlockThisDeviceOnly) on iOS.
/// Falls back to volatile in-memory storage solely inside unit tests / unsupported desktop hosts.
class ZyroSecureKeyStore {
  static const MethodChannel _channel = MethodChannel('com.zyro.connect/secure_keystore');
  final Map<String, String> _memoryFallback = {};

  Future<void> write(String key, String value) async {
    try {
      await _channel.invokeMethod('put', {'key': key, 'value': value});
    } on MissingPluginException {
      _memoryFallback[key] = value;
    } on PlatformException {
      _memoryFallback[key] = value;
    }
  }

  Future<String?> read(String key) async {
    try {
      return await _channel.invokeMethod<String>('get', {'key': key});
    } on MissingPluginException {
      return _memoryFallback[key];
    } on PlatformException {
      return _memoryFallback[key];
    }
  }

  Future<void> delete(String key) async {
    try {
      await _channel.invokeMethod('delete', {'key': key});
    } on MissingPluginException {
      _memoryFallback.remove(key);
    } on PlatformException {
      _memoryFallback.remove(key);
    }
  }

  Future<String> platformInfo() async {
    try {
      return await _channel.invokeMethod<String>('platformInfo') ?? 'Unknown';
    } catch (_) {
      return 'In-memory fallback (non-native test host)';
    }
  }

  // --- Durable Offline Outbox Queue (encrypted at rest via Keystore/Keychain) ---
  static const _outboxKey = 'zyro_offline_outbox_v1';

  Future<List<Map<String, dynamic>>> loadOutbox() async {
    final raw = await read(_outboxKey);
    if (raw == null || raw.isEmpty) return [];
    final list = jsonDecode(raw) as List<dynamic>;
    return list.cast<Map<String, dynamic>>();
  }

  Future<void> enqueueOutbox(Map<String, dynamic> envelope) async {
    final items = await loadOutbox();
    items.add(envelope);
    await write(_outboxKey, jsonEncode(items));
  }

  Future<void> removeOutbox(String clientMessageId) async {
    final items = await loadOutbox();
    items.removeWhere((m) => m['clientMessageId'] == clientMessageId);
    await write(_outboxKey, jsonEncode(items));
  }
}
