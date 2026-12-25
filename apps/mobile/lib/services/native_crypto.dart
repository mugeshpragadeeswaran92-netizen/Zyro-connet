import 'dart:convert';
import 'package:flutter/services.dart';
import 'package:crypto/crypto.dart';
import 'secure_store.dart';

const String directE2eeProtocol = 'e2ee-ecdh-p256-aes256gcm-v1';
const String groupE2eeProtocol = 'e2ee-sender-key-v1';

class IdentityKeyBundle {
  final String publicJwkString;
  final String signingPublicJwkString;
  final String fingerprint;

  const IdentityKeyBundle({
    required this.publicJwkString,
    required this.signingPublicJwkString,
    required this.fingerprint,
  });
}

class EncryptedEnvelope {
  final String ciphertext;
  final String iv;
  final String protocol;
  final int envelopeVersion;
  final String algorithm;
  final int? groupEpoch;

  const EncryptedEnvelope({
    required this.ciphertext,
    required this.iv,
    required this.protocol,
    this.envelopeVersion = 2,
    required this.algorithm,
    this.groupEpoch,
  });
}

class RecipientDevice {
  final String userId;
  final String deviceId;
  final String identityKeyPub;

  const RecipientDevice({
    required this.userId,
    required this.deviceId,
    required this.identityKeyPub,
  });
}

/// Wire-compatible native cryptographic bridge (`com.zyro.connect/native_crypto`).
/// - Android: JCA EC P-256 ECDH/ECDSA + HKDF-SHA-256 + AES-256-GCM (AndroidKeyStore-wrapped)
/// - iOS: Apple CryptoKit P-256 ECDH/ECDSA + HKDF-SHA-256 + AES-256-GCM (Keychain-backed)
///
/// Honest note: Matches Web Crypto `e2ee-ecdh-p256-aes256gcm-v1`, `e2ee-sender-key-v1`,
/// and `MEDIA-AES-256-GCM+ECDH-P256-WRAP` wire formats. Does NOT provide Double Ratchet
/// forward secrecy or post-compromise recovery.
class ZyroNativeCrypto {
  static const MethodChannel _channel = MethodChannel('com.zyro.connect/native_crypto');
  final ZyroSecureKeyStore _store;

  ZyroNativeCrypto(this._store);

  static bool isValidPublicP256Jwk(String? jwkString) {
    if (jwkString == null || jwkString.isEmpty) return false;
    if (jwkString.contains('"pending"') || jwkString.contains('"adminPortal"')) return false;
    try {
      final decoded = jsonDecode(jwkString);
      if (decoded is! Map<String, dynamic>) return false;
      if (decoded.containsKey('d')) return false;
      return decoded['kty'] == 'EC' &&
          decoded['crv'] == 'P-256' &&
          decoded['x'] is String &&
          decoded['y'] is String;
    } catch (_) {
      return false;
    }
  }

  static String computeFingerprint(String publicJwkString) {
    final decoded = jsonDecode(publicJwkString) as Map<String, dynamic>;
    final canonical = jsonEncode({
      'crv': decoded['crv'],
      'kty': decoded['kty'],
      'x': decoded['x'],
      'y': decoded['y'],
    });
    return sha256.convert(utf8.encode(canonical)).toString();
  }

  Future<String> platformInfo() async {
    try {
      return await _channel.invokeMethod<String>('platformInfo') ?? 'Unknown native crypto backend';
    } on MissingPluginException {
      return 'Native crypto plugin unavailable in this host environment';
    }
  }

  Future<IdentityKeyBundle> getOrCreateIdentityKey() async {
    final res = await _channel.invokeMapMethod<String, dynamic>('getOrCreateIdentityKey');
    if (res == null) {
      throw StateError('Native crypto failed to return identity key bundle.');
    }
    return IdentityKeyBundle(
      publicJwkString: res['publicJwkString'].toString(),
      signingPublicJwkString: res['signingPublicJwkString'].toString(),
      fingerprint: res['fingerprint'].toString(),
    );
  }

  Future<String> signRegistrationProof(String message) async {
    final sig = await _channel.invokeMethod<String>('signRegistrationProof', {'message': message});
    if (sig == null || sig.isEmpty) throw StateError('Native crypto returned empty signature.');
    return sig;
  }

  Future<String> signKeyRotationProof(String deviceId, String newFingerprint) {
    return signRegistrationProof('zyro-key-rotate:$deviceId:$newFingerprint');
  }

  // --- Peer Key-Change Detection (TOFU stored in Keystore/Keychain) ---
  Future<bool> checkAndRecordPeerFingerprint(String peerDeviceId, String peerPublicJwkString) async {
    if (!isValidPublicP256Jwk(peerPublicJwkString)) return false;
    final fp = computeFingerprint(peerPublicJwkString);
    final key = 'zyro_tofu_fp_$peerDeviceId';
    final previous = await _store.read(key);
    await _store.write(key, fp);
    return previous != null && previous != fp;
  }

  // --- Direct 1:1 Encryption (e2ee-ecdh-p256-aes256gcm-v1) ---
  Future<EncryptedEnvelope> encryptDirectMessage({
    required String plaintext,
    required String conversationId,
    required String peerPublicJwkString,
  }) async {
    if (!isValidPublicP256Jwk(peerPublicJwkString)) {
      throw ArgumentError('Peer device does not hold a valid EC P-256 public key.');
    }
    final res = await _channel.invokeMapMethod<String, dynamic>('deriveAndEncrypt', {
      'peerPublicJwkString': peerPublicJwkString,
      'salt': 'zyro-connect:$conversationId',
      'info': 'zyro-dm-aes256gcm-v1',
      'plaintextBase64': base64Encode(utf8.encode(plaintext)),
    });
    if (res == null) throw StateError('Native encryptDirectMessage returned null.');
    return EncryptedEnvelope(
      ciphertext: res['ciphertext'].toString(),
      iv: res['iv'].toString(),
      protocol: directE2eeProtocol,
      algorithm: 'ECDH-P256+HKDF-SHA256+AES-256-GCM',
    );
  }

  Future<String> decryptDirectMessage({
    required String ciphertext,
    required String iv,
    required String conversationId,
    required String protocol,
    required String? peerPublicJwkString,
  }) async {
    if (protocol == 'zyro-group-envelope-v1') {
      throw StateError('Legacy insecure group protocol rejected.');
    }
    if (!isValidPublicP256Jwk(peerPublicJwkString)) {
      throw StateError('Sender/peer device lacks a valid P-256 public identity key.');
    }
    final plainB64 = await _channel.invokeMethod<String>('deriveAndDecrypt', {
      'peerPublicJwkString': peerPublicJwkString,
      'salt': 'zyro-connect:$conversationId',
      'info': 'zyro-dm-aes256gcm-v1',
      'ciphertext': ciphertext,
      'iv': iv,
    });
    if (plainB64 == null) throw StateError('Native deriveAndDecrypt returned null.');
    return utf8.decode(base64Decode(plainB64));
  }

  // --- Group Sender-Key Encryption (e2ee-sender-key-v1) ---
  String _senderKeyStorageId(String conversationId, int epoch, String senderDeviceId) =>
      'zyro_gsk_${conversationId}_e${epoch}_$senderDeviceId';

  Future<String?> getStoredSenderKeyBase64(String conversationId, int epoch, String senderDeviceId) {
    return _store.read(_senderKeyStorageId(conversationId, epoch, senderDeviceId));
  }

  Future<Map<String, dynamic>> createAndWrapGroupSenderKey({
    required String conversationId,
    required int epoch,
    required String senderDeviceId,
    required List<RecipientDevice> recipients,
  }) async {
    final identity = await getOrCreateIdentityKey();
    final rawKeyB64 = await _channel.invokeMethod<String>('generateRandomBytes', {'length': 32});
    if (rawKeyB64 == null) throw StateError('Failed to generate random sender key.');

    final envelopes = <Map<String, String>>[];
    for (final r in recipients) {
      if (!isValidPublicP256Jwk(r.identityKeyPub)) {
        throw ArgumentError('Recipient device ${r.deviceId} lacks a valid EC P-256 public key.');
      }
      final wrapped = await _channel.invokeMapMethod<String, dynamic>('deriveAndEncrypt', {
        'peerPublicJwkString': r.identityKeyPub,
        'salt': 'zyro-group-wrap:$conversationId:epoch:$epoch',
        'info': 'zyro-sender-key-wrap-v1',
        'plaintextBase64': rawKeyB64,
      });
      if (wrapped == null) throw StateError('Failed to wrap sender key for ${r.deviceId}.');
      envelopes.add({
        'recipientUserId': r.userId,
        'recipientDeviceId': r.deviceId,
        'wrappedKey': wrapped['ciphertext'].toString(),
        'wrapIv': wrapped['iv'].toString(),
      });
    }

    await _store.write(_senderKeyStorageId(conversationId, epoch, senderDeviceId), rawKeyB64);
    return {
      'senderPublicKeyJwk': identity.publicJwkString,
      'envelopes': envelopes,
      'senderKeyBase64': rawKeyB64,
    };
  }

  Future<String> unwrapAndStoreGroupSenderKey({
    required String conversationId,
    required int epoch,
    required String senderDeviceId,
    required String senderPublicKeyJwk,
    required String wrappedKey,
    required String wrapIv,
  }) async {
    if (!isValidPublicP256Jwk(senderPublicKeyJwk)) {
      throw ArgumentError('Invalid senderPublicKeyJwk for group sender key.');
    }
    final rawKeyB64 = await _channel.invokeMethod<String>('deriveAndDecrypt', {
      'peerPublicJwkString': senderPublicKeyJwk,
      'salt': 'zyro-group-wrap:$conversationId:epoch:$epoch',
      'info': 'zyro-sender-key-wrap-v1',
      'ciphertext': wrappedKey,
      'iv': wrapIv,
    });
    if (rawKeyB64 == null) throw StateError('Failed to unwrap sender key.');
    await _store.write(_senderKeyStorageId(conversationId, epoch, senderDeviceId), rawKeyB64);
    return rawKeyB64;
  }

  Future<EncryptedEnvelope> encryptGroupMessage({
    required String plaintext,
    required String senderKeyBase64,
    required int epoch,
  }) async {
    final res = await _channel.invokeMapMethod<String, dynamic>('encryptAesGcmRaw', {
      'keyBase64': senderKeyBase64,
      'plaintextBase64': base64Encode(utf8.encode(plaintext)),
    });
    if (res == null) throw StateError('Native encryptGroupMessage returned null.');
    return EncryptedEnvelope(
      ciphertext: res['ciphertext'].toString(),
      iv: res['iv'].toString(),
      protocol: groupE2eeProtocol,
      algorithm: 'SENDER-KEY-P256+HKDF-SHA256+AES-256-GCM',
      groupEpoch: epoch,
    );
  }

  Future<String> decryptGroupMessage({
    required String ciphertext,
    required String iv,
    required String senderKeyBase64,
  }) async {
    final plainB64 = await _channel.invokeMethod<String>('decryptAesGcmRaw', {
      'keyBase64': senderKeyBase64,
      'ciphertext': ciphertext,
      'iv': iv,
    });
    if (plainB64 == null) throw StateError('Native decryptGroupMessage returned null.');
    return utf8.decode(base64Decode(plainB64));
  }

  // --- Media Encryption / Decryption (V2.2 AAD-bound, static ECDH wrap — no FS) ---
  Future<Map<String, dynamic>> encryptMediaBytes({
    required Uint8List plainBytes,
    required String conversationId,
    required String senderDeviceId,
    required List<RecipientDevice> recipients,
  }) async {
    final identity = await getOrCreateIdentityKey();
    final mediaKeyB64 = await _channel.invokeMethod<String>('generateRandomBytes', {'length': 32});
    if (mediaKeyB64 == null) throw StateError('Failed to generate media key.');

    final mediaAadB64 = base64Encode(utf8.encode('zyro-media-v2.2:$conversationId:$senderDeviceId'));
    final ctRes = await _channel.invokeMapMethod<String, dynamic>('encryptAesGcmRaw', {
      'keyBase64': mediaKeyB64,
      'plaintextBase64': base64Encode(plainBytes),
      'aadBase64': mediaAadB64,
    });
    if (ctRes == null) throw StateError('Failed to encrypt media bytes.');

    final envelopes = <Map<String, String>>[];
    for (final r in recipients) {
      if (!isValidPublicP256Jwk(r.identityKeyPub)) {
        throw ArgumentError('Recipient device ${r.deviceId} lacks a valid EC P-256 public key.');
      }
      final wrapAadB64 = base64Encode(
        utf8.encode('zyro-media-wrap-aad:$conversationId:$senderDeviceId:${r.deviceId}'),
      );
      final wrapped = await _channel.invokeMapMethod<String, dynamic>('deriveAndEncrypt', {
        'peerPublicJwkString': r.identityKeyPub,
        'salt': 'zyro-media-wrap:$conversationId:$senderDeviceId:${r.deviceId}',
        'info': 'zyro-media-e2ee-v2.2',
        'plaintextBase64': mediaKeyB64,
        'aadBase64': wrapAadB64,
      });
      if (wrapped == null) throw StateError('Failed to wrap media key for ${r.deviceId}.');
      envelopes.add({
        'recipientUserId': r.userId,
        'recipientDeviceId': r.deviceId,
        'wrappedKey': wrapped['ciphertext'].toString(),
        'wrapIv': wrapped['iv'].toString(),
      });
    }

    final cipherBytes = base64Decode(ctRes['ciphertext'].toString());
    return {
      'ciphertextBytes': cipherBytes,
      'iv': ctRes['iv'].toString(),
      'sha256': sha256.convert(cipherBytes).toString(),
      'senderPublicKeyJwk': identity.publicJwkString,
      'envelopes': envelopes,
    };
  }

  Future<Uint8List> decryptMediaBytes({
    required Uint8List ciphertextBytes,
    required String mediaIv,
    String? expectedSha256,
    required String conversationId,
    required String senderDeviceId,
    required String recipientDeviceId,
    required String senderPublicKeyJwk,
    required String wrappedKey,
    required String wrapIv,
  }) async {
    if (expectedSha256 != null &&
        sha256.convert(ciphertextBytes).toString() != expectedSha256.toLowerCase()) {
      throw StateError('Encrypted media SHA-256 integrity check failed.');
    }
    final wrapAadB64 = base64Encode(
      utf8.encode('zyro-media-wrap-aad:$conversationId:$senderDeviceId:$recipientDeviceId'),
    );
    final mediaKeyB64 = await _channel.invokeMethod<String>('deriveAndDecrypt', {
      'peerPublicJwkString': senderPublicKeyJwk,
      'salt': 'zyro-media-wrap:$conversationId:$senderDeviceId:$recipientDeviceId',
      'info': 'zyro-media-e2ee-v2.2',
      'ciphertext': wrappedKey,
      'iv': wrapIv,
      'aadBase64': wrapAadB64,
    });
    if (mediaKeyB64 == null) throw StateError('Failed to unwrap media key.');

    final mediaAadB64 = base64Encode(utf8.encode('zyro-media-v2.2:$conversationId:$senderDeviceId'));
    final plainB64 = await _channel.invokeMethod<String>('decryptAesGcmRaw', {
      'keyBase64': mediaKeyB64,
      'ciphertext': base64Encode(ciphertextBytes),
      'iv': mediaIv,
      'aadBase64': mediaAadB64,
    });
    if (plainB64 == null) throw StateError('Failed to decrypt media bytes.');
    return base64Decode(plainB64);
  }
}
