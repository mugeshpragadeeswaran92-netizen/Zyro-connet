import 'dart:convert';
import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';

class SecureStorageException implements Exception {
  final String message;
  final Object? cause;
  const SecureStorageException(this.message, [this.cause]);

  @override
  String toString() => 'SecureStorageException: $message';
}

/// Platform-secure storage backed by AndroidKeyStore (AES-256-GCM) on Android
/// and iOS Keychain (kSecAttrAccessibleWhenUnlockedThisDeviceOnly) on iOS.
///
/// V2.3 Security Rule:
/// - **Fail-closed in production.** Silent in-memory fallback has been removed.
/// - Volatile memory fallback is permitted ONLY when `allowInMemoryFallbackForTests: true`
///   is explicitly supplied by a unit test.
/// - Every persistence write can be verified via read-back, and the offline outbox is
///   SHA-256 integrity-checked, bounded, deduplicated, and written via a two-phase swap.
class ZyroSecureKeyStore {
  static const MethodChannel _channel = MethodChannel('com.zyro.connect/secure_keystore');
  static const int maxOutboxItems = 100;
  static const int maxOutboxRetentionHours = 72;
  static const int maxOutboxRetries = 6;

  final bool allowInMemoryFallbackForTests;
  final Map<String, String> _memoryFallback = {};

  ZyroSecureKeyStore({this.allowInMemoryFallbackForTests = false});

  Future<void> write(String key, String value) async {
    try {
      final ok = await _channel.invokeMethod<bool>('put', {'key': key, 'value': value});
      if (ok != true) {
        throw SecureStorageException('Native secure storage returned failure for key="$key".');
      }
    } on MissingPluginException catch (e) {
      if (allowInMemoryFallbackForTests) {
        _memoryFallback[key] = value;
        return;
      }
      throw SecureStorageException('Secure storage plugin missing — refusing insecure fallback.', e);
    } on PlatformException catch (e) {
      if (allowInMemoryFallbackForTests) {
        _memoryFallback[key] = value;
        return;
      }
      throw SecureStorageException('Native secure storage write failed: ${e.message}', e);
    }
  }

  /// Writes and reads back to confirm durability. Fails closed on mismatch.
  Future<void> writeVerified(String key, String value) async {
    await write(key, value);
    final check = await read(key);
    if (check != value) {
      throw SecureStorageException('Secure storage read-back verification failed for key="$key".');
    }
  }

  Future<String?> read(String key) async {
    try {
      return await _channel.invokeMethod<String>('get', {'key': key});
    } on MissingPluginException catch (e) {
      if (allowInMemoryFallbackForTests) return _memoryFallback[key];
      throw SecureStorageException('Secure storage plugin missing — cannot read key="$key".', e);
    } on PlatformException catch (e) {
      if (allowInMemoryFallbackForTests) return _memoryFallback[key];
      throw SecureStorageException('Native secure storage read failed: ${e.message}', e);
    }
  }

  Future<void> delete(String key) async {
    try {
      final ok = await _channel.invokeMethod<bool>('delete', {'key': key});
      if (ok != true) {
        throw SecureStorageException('Native secure storage returned failure deleting key="$key".');
      }
    } on MissingPluginException catch (e) {
      if (allowInMemoryFallbackForTests) {
        _memoryFallback.remove(key);
        return;
      }
      throw SecureStorageException('Secure storage plugin missing — cannot delete key="$key".', e);
    } on PlatformException catch (e) {
      if (allowInMemoryFallbackForTests) {
        _memoryFallback.remove(key);
        return;
      }
      throw SecureStorageException('Native secure storage delete failed: ${e.message}', e);
    }
  }

  Future<Map<String, dynamic>> getSecurityCapabilities() async {
    try {
      final caps = await _channel.invokeMapMethod<String, dynamic>('getSecurityCapabilities');
      if (caps != null) return caps;
    } catch (_) {}
    return {
      'platform': 'unknown',
      'keystoreType': allowInMemoryFallbackForTests
          ? 'In-memory test fallback (explicitly enabled)'
          : 'Unavailable (fail-closed)',
      'masterKeyHardwareBacked': false,
      'masterKeySecurityLevel': 'UNAVAILABLE',
      'identityKeyNonExportableInHardware': false,
      'secureEnclaveSupported': false,
    };
  }

  Future<String> platformInfo() async {
    try {
      return await _channel.invokeMethod<String>('platformInfo') ?? 'Unknown';
    } catch (_) {
      return allowInMemoryFallbackForTests
          ? 'In-memory test fallback (explicitly enabled)'
          : 'Native secure storage unavailable (fail-closed)';
    }
  }

  // --- Crash-Safe, Integrity-Verified, Bounded Offline Outbox ---
  static const _outboxKey = 'zyro_offline_outbox_v2';
  static const _outboxTmpKey = 'zyro_offline_outbox_tmp_v2';

  String _encodeVerifiedOutbox(List<Map<String, dynamic>> items) {
    final itemsJson = jsonEncode(items);
    final digest = sha256.convert(utf8.encode(itemsJson)).toString();
    return jsonEncode({
      'version': 1,
      'sha256': digest,
      'itemsJson': itemsJson,
    });
  }

  List<Map<String, dynamic>> _decodeVerifiedOutbox(String raw) {
    final env = jsonDecode(raw) as Map<String, dynamic>;
    final itemsJson = env['itemsJson']?.toString();
    final expectedHash = env['sha256']?.toString();
    if (itemsJson == null || expectedHash == null) {
      throw const SecureStorageException('Corrupted offline outbox envelope (missing integrity fields).');
    }
    final actualHash = sha256.convert(utf8.encode(itemsJson)).toString();
    if (actualHash != expectedHash) {
      throw const SecureStorageException('Offline outbox SHA-256 integrity check failed (tampered or truncated).');
    }
    final list = jsonDecode(itemsJson) as List<dynamic>;
    return list.map((e) => Map<String, dynamic>.from(e as Map)).toList();
  }

  List<Map<String, dynamic>> _pruneExpired(List<Map<String, dynamic>> items) {
    final cutoff = DateTime.now().subtract(const Duration(hours: maxOutboxRetentionHours));
    return items.where((item) {
      final rawTs = item['queuedAt']?.toString();
      if (rawTs == null) return true;
      final parsed = DateTime.tryParse(rawTs);
      return parsed == null || parsed.isAfter(cutoff);
    }).toList();
  }

  Future<void> _saveOutboxAtomic(List<Map<String, dynamic>> items) async {
    final pruned = _pruneExpired(items);
    if (pruned.length > maxOutboxItems) {
      throw SecureStorageException(
        'Offline outbox limit reached ($maxOutboxItems messages). Please reconnect to sync queued messages.',
      );
    }
    final encoded = _encodeVerifiedOutbox(pruned);
    // Two-phase crash-safe write: temp -> verify -> primary -> verify -> clean temp
    await writeVerified(_outboxTmpKey, encoded);
    await writeVerified(_outboxKey, encoded);
    await delete(_outboxTmpKey);
  }

  Future<List<Map<String, dynamic>>> loadOutbox() async {
    final raw = await read(_outboxKey);
    if (raw == null || raw.isEmpty) {
      // Recovery check: if a previous crash left a valid temp snapshot, recover it
      final tmp = await read(_outboxTmpKey);
      if (tmp == null || tmp.isEmpty) return [];
      final recovered = _decodeVerifiedOutbox(tmp);
      await writeVerified(_outboxKey, tmp);
      await delete(_outboxTmpKey);
      return _pruneExpired(recovered);
    }
    return _pruneExpired(_decodeVerifiedOutbox(raw));
  }

  /// Deduplicated, crash-safe enqueue by `clientMessageId`.
  Future<void> enqueueOutbox(Map<String, dynamic> envelope) async {
    final cid = envelope['clientMessageId']?.toString();
    if (cid == null || cid.isEmpty) {
      throw const SecureStorageException('Outbox item requires a non-empty clientMessageId.');
    }
    final items = await loadOutbox();
    final idx = items.indexWhere((m) => m['clientMessageId'] == cid);
    final stamped = {
      ...envelope,
      'queuedAt': envelope['queuedAt'] ?? DateTime.now().toIso8601String(),
      'retryCount': (envelope['retryCount'] as num?)?.toInt() ?? 0,
      'status': envelope['status'] ?? 'queued',
    };
    if (idx >= 0) {
      items[idx] = stamped;
    } else {
      items.add(stamped);
    }
    await _saveOutboxAtomic(items);
  }

  Future<void> updateOutboxItem(String clientMessageId, Map<String, dynamic> patch) async {
    final items = await loadOutbox();
    final idx = items.indexWhere((m) => m['clientMessageId'] == clientMessageId);
    if (idx < 0) return;
    items[idx] = {...items[idx], ...patch};
    await _saveOutboxAtomic(items);
  }

  Future<void> removeOutbox(String clientMessageId) async {
    final items = await loadOutbox();
    items.removeWhere((m) => m['clientMessageId'] == clientMessageId);
    await _saveOutboxAtomic(items);
  }

  /// Exponential retry backoff helper (2s -> 4s -> 8s -> 16s -> 32s -> 60s).
  static Duration computeRetryBackoff(int retryCount) {
    final clamped = retryCount.clamp(0, maxOutboxRetries);
    final seconds = (2 << clamped).clamp(2, 60);
    return Duration(seconds: seconds);
  }
}
