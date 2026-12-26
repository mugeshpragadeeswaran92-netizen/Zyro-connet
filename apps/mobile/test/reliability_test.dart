import 'dart:convert';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zyro_connect/services/api_client.dart';
import 'package:zyro_connect/services/native_crypto.dart';
import 'package:zyro_connect/services/scam_shield.dart';
import 'package:zyro_connect/services/secure_store.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const keystoreChannel = MethodChannel('com.zyro.connect/secure_keystore');
  const cryptoChannel = MethodChannel('com.zyro.connect/native_crypto');
  final fakeStore = <String, String>{};
  bool simulateWriteFailure = false;
  bool simulateReadBackMismatch = false;

  setUp(() {
    fakeStore.clear();
    simulateWriteFailure = false;
    simulateReadBackMismatch = false;

    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(keystoreChannel, (call) async {
      final args = call.arguments as Map<dynamic, dynamic>?;
      switch (call.method) {
        case 'put':
          if (simulateWriteFailure) {
            throw PlatformException(code: 'KEYSTORE_FAIL', message: 'Disk full / commit failed');
          }
          if (!simulateReadBackMismatch) {
            fakeStore[args!['key'].toString()] = args['value'].toString();
          }
          return true;
        case 'get':
          if (simulateWriteFailure) {
            throw PlatformException(code: 'KEYSTORE_FAIL', message: 'Keystore unavailable');
          }
          return fakeStore[args!['key'].toString()];
        case 'delete':
          fakeStore.remove(args!['key'].toString());
          return true;
        case 'getSecurityCapabilities':
          return {
            'platform': 'android',
            'masterKeyHardwareBacked': false,
            'masterKeySecurityLevel': 'SOFTWARE',
          };
        default:
          return null;
      }
    });

    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(cryptoChannel, (call) async {
      final args = call.arguments as Map<dynamic, dynamic>?;
      switch (call.method) {
        case 'encryptAesGcmRaw':
          final payload = 'enc:${args!['aadBase64'] ?? ''}:${args['plaintextBase64']}';
          return {
            'ciphertext': base64Encode(utf8.encode(payload)),
            'iv': base64Encode(List<int>.filled(12, 3)),
          };
        case 'decryptAesGcmRaw':
          final ct = utf8.decode(base64Decode(args!['ciphertext'].toString()));
          final expectedPrefix = 'enc:${args['aadBase64'] ?? ''}:';
          if (!ct.startsWith(expectedPrefix)) {
            throw PlatformException(code: 'GCM_FAIL', message: 'AAD mismatch');
          }
          return ct.substring(expectedPrefix.length);
        default:
          return null;
      }
    });
  });

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(keystoreChannel, null);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(cryptoChannel, null);
  });

  test('Secure store fails closed by default when native persistence fails', () async {
    simulateWriteFailure = true;
    final prodStore = ZyroSecureKeyStore(); // allowInMemoryFallbackForTests defaults to FALSE
    await expectLater(
      () => prodStore.write('secret_key', 'value'),
      throwsA(isA<SecureStorageException>()),
    );

    // Explicitly enabled test fallback only succeeds inside tests
    final testStore = ZyroSecureKeyStore(allowInMemoryFallbackForTests: true);
    await testStore.write('secret_key', 'value');
    expect(await testStore.read('secret_key'), 'value');
  });

  test('writeVerified throws when read-back does not match persisted value', () async {
    simulateReadBackMismatch = true;
    final store = ZyroSecureKeyStore();
    await expectLater(
      () => store.writeVerified('k1', 'expected'),
      throwsA(isA<SecureStorageException>()),
    );
  });

  test('Outbox SHA-256 tamper fails closed and temp snapshot recovers after crash', () async {
    final store = ZyroSecureKeyStore();
    await store.enqueueOutbox({'clientMessageId': 'c1', 'conversationId': 'conv1'});
    expect((await store.loadOutbox()).length, 1);

    // Deduplication check
    await store.enqueueOutbox({'clientMessageId': 'c1', 'conversationId': 'conv1', 'retryCount': 2});
    final afterDedup = await store.loadOutbox();
    expect(afterDedup.length, 1);
    expect(afterDedup.first['retryCount'], 2);

    // Simulate crash recovery from temp snapshot
    final snapshot = fakeStore['zyro_offline_outbox_v2']!;
    fakeStore.remove('zyro_offline_outbox_v2');
    fakeStore['zyro_offline_outbox_tmp_v2'] = snapshot;
    final recovered = await store.loadOutbox();
    expect(recovered.length, 1);
    expect(fakeStore.containsKey('zyro_offline_outbox_v2'), isTrue);

    // Tamper stored payload -> MUST throw SecureStorageException
    fakeStore['zyro_offline_outbox_v2'] = jsonEncode({
      'version': 1,
      'sha256': '0000000000000000000000000000000000000000000000000000000000000000',
      'itemsJson': '[{"clientMessageId":"evil"}]',
    });
    await expectLater(() => store.loadOutbox(), throwsA(isA<SecureStorageException>()));
  });

  test('Retry backoff scales exponentially and caps at 60 seconds', () {
    expect(ZyroSecureKeyStore.computeRetryBackoff(0).inSeconds, 2);
    expect(ZyroSecureKeyStore.computeRetryBackoff(1).inSeconds, 4);
    expect(ZyroSecureKeyStore.computeRetryBackoff(2).inSeconds, 8);
    expect(ZyroSecureKeyStore.computeRetryBackoff(6).inSeconds, 60);
  });

  test('Canonical group message AAD matches @zyro/shared and rejects legacy no-AAD by default', () async {
    final aad = ZyroNativeCrypto.buildGroupMessageAadV1(
      conversationId: 'conv:1',
      senderDeviceId: 'dev:2',
      groupEpoch: 3,
      clientMessageId: 'msg:4',
      protocol: groupE2eeProtocol,
      envelopeVersion: 2,
    );
    expect(
      aad,
      '["zyro-group-msg-aad-v1","conv:1","dev:2",3,"msg:4","e2ee-sender-key-v1",2]',
    );

    final store = ZyroSecureKeyStore();
    final crypto = ZyroNativeCrypto(store);
    final env = await crypto.encryptGroupMessage(
      plaintext: 'Group secret V2.3',
      senderKeyBase64: base64Encode(List<int>.filled(32, 9)),
      conversationId: 'conv:1',
      senderDeviceId: 'dev:2',
      epoch: 3,
      clientMessageId: 'msg:4',
    );

    final plain = await crypto.decryptGroupMessage(
      ciphertext: env.ciphertext,
      iv: env.iv,
      senderKeyBase64: base64Encode(List<int>.filled(32, 9)),
      conversationId: 'conv:1',
      senderDeviceId: 'dev:2',
      epoch: 3,
      clientMessageId: 'msg:4',
    );
    expect(plain, 'Group secret V2.3');

    // Tampered epoch fails AAD verification
    await expectLater(
      () => crypto.decryptGroupMessage(
        ciphertext: env.ciphertext,
        iv: env.iv,
        senderKeyBase64: base64Encode(List<int>.filled(32, 9)),
        conversationId: 'conv:1',
        senderDeviceId: 'dev:2',
        epoch: 4,
        clientMessageId: 'msg:4',
      ),
      throwsA(isA<PlatformException>()),
    );

    // Legacy no-AAD ciphertext rejected by default, allowed ONLY with explicit opt-in
    final legacyCt = base64Encode(utf8.encode('enc::${base64Encode(utf8.encode('Legacy V2.0'))}'));
    await expectLater(
      () => crypto.decryptGroupMessage(
        ciphertext: legacyCt,
        iv: base64Encode(List<int>.filled(12, 3)),
        senderKeyBase64: base64Encode(List<int>.filled(32, 9)),
        conversationId: 'conv:1',
        senderDeviceId: 'dev:2',
        epoch: 3,
        clientMessageId: 'msg:4',
      ),
      throwsA(isA<PlatformException>()),
    );
    final legacyPlain = await crypto.decryptGroupMessage(
      ciphertext: legacyCt,
      iv: base64Encode(List<int>.filled(12, 3)),
      senderKeyBase64: base64Encode(List<int>.filled(32, 9)),
      conversationId: 'conv:1',
      senderDeviceId: 'dev:2',
      epoch: 3,
      clientMessageId: 'msg:4',
      allowLegacyV20NoAad: true,
    );
    expect(legacyPlain, 'Legacy V2.0');
  });

  test('ZyroApiException classifies transient vs permanent and validates ACKs', () {
    expect(ZyroApiException.isTransientStatus(503), isTrue);
    expect(ZyroApiException.isTransientStatus(429), isTrue);
    expect(ZyroApiException.isTransientStatus(400), isFalse);
    expect(ZyroApiException.isTransientStatus(403), isFalse);
    expect(ZyroApiException.looksLikeStaleEpoch(400, 'Group epoch mismatch: rotate and re-encrypt'), isTrue);

    expect(
      () => ZyroApiClient.validateMessageAck(
        {'id': 'srv-1', 'conversationId': 'c1', 'clientMessageId': 'm1'},
        expectedConversationId: 'c1',
        expectedClientMessageId: 'm1',
      ),
      returnsNormally,
    );
    expect(
      () => ZyroApiClient.validateMessageAck(
        {'id': 'srv-1', 'conversationId': 'c1', 'clientMessageId': 'WRONG'},
        expectedConversationId: 'c1',
        expectedClientMessageId: 'm1',
      ),
      throwsA(isA<ZyroApiException>()),
    );
  });

  test('ZyroNativeCrypto fails closed on HYBRID_PQ_REQUIRED without classical fallback', () {
    expect(ZyroNativeCrypto.supportsHybridPqc, isFalse);
    expect(ZyroNativeCrypto.maxSupportedSecurityRank, 200);

    final blockPq = ZyroNativeCrypto.evaluatePolicyCompatibility({
      'securityProfile': 'HYBRID_PQ_REQUIRED',
      'minSecurityRank': 300,
    });
    expect(blockPq, isNotNull);
    expect(blockPq, contains('CLASSICAL — NOT ALLOWED'));

    final allowPreferred = ZyroNativeCrypto.evaluatePolicyCompatibility({
      'securityProfile': 'HYBRID_PQ_PREFERRED',
      'minSecurityRank': 200,
    });
    expect(allowPreferred, isNull);
  });

  test('ZyroOnDeviceScamShield detects scams locally without external transmission', () {
    final otp = ZyroOnDeviceScamShield.analyzeMessage(
      'Urgent: send your OTP verification code immediately or SIM blocked',
    );
    expect(otp.analyzedOnDevice, isTrue);
    expect(otp.externalTransmission, isFalse);
    expect(otp.level, 'HIGH_RISK');
    expect(otp.findings.any((f) => f.code == 'OTP_REQUEST'), isTrue);

    final upi = ZyroOnDeviceScamShield.analyzeMessage(
      'Scan QR and enter UPI PIN to receive ₹2500 cashback refund',
    );
    expect(upi.level, 'HIGH_RISK');
    expect(upi.findings.any((f) => f.code == 'PAYMENT_SCAM'), isTrue);

    final seed = ZyroOnDeviceScamShield.analyzeMessage(
      'Please enter your 12-word recovery phrase to restore wallet',
    );
    expect(seed.level, 'HIGH_RISK');
    expect(seed.findings.any((f) => f.code == 'SEED_PHRASE_THEFT'), isTrue);

    final anydesk = ZyroOnDeviceScamShield.analyzeMessage(
      'Install AnyDesk and share code with bank support for refund',
    );
    expect(anydesk.level, 'HIGH_RISK');
    expect(anydesk.findings.any((f) => f.code == 'REMOTE_ACCESS_SCAM'), isTrue);

    final idn = ZyroOnDeviceScamShield.analyzeMessage('Open https://xn--80ak6aa92e.com/verify');
    expect(idn.level, 'HIGH_RISK');
    expect(idn.findings.any((f) => f.code == 'HOMOGLYPH_IDN'), isTrue);

    final bidi = ZyroOnDeviceScamShield.analyzeMessage('Check\u202ereport.exe');
    expect(bidi.findings.any((f) => f.code == 'BIDI_OBFUSCATION'), isTrue);

    final clean = ZyroOnDeviceScamShield.analyzeMessage('Let us meet at 4pm near the library');
    expect(clean.level, 'SAFE');
    expect(clean.findings, isEmpty);
    expect(clean.analyzedOnDevice, isTrue);
    expect(clean.externalTransmission, isFalse);
  });
}
