import 'dart:convert';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zyro_connect/services/native_crypto.dart';
import 'package:zyro_connect/services/secure_store.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const cryptoChannel = MethodChannel('com.zyro.connect/native_crypto');
  const keystoreChannel = MethodChannel('com.zyro.connect/secure_keystore');
  final fakeStore = <String, String>{};
  const samplePubJwk =
      '{"crv":"P-256","kty":"EC","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}';
  const rotatedPubJwk =
      '{"crv":"P-256","kty":"EC","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}';

  setUp(() {
    fakeStore.clear();
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(keystoreChannel, (call) async {
      final args = call.arguments as Map<dynamic, dynamic>?;
      switch (call.method) {
        case 'put':
          fakeStore[args!['key'].toString()] = args['value'].toString();
          return true;
        case 'get':
          return fakeStore[args!['key'].toString()];
        case 'delete':
          fakeStore.remove(args!['key'].toString());
          return true;
        case 'platformInfo':
          return 'MockKeyStore';
        default:
          return null;
      }
    });

    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(cryptoChannel, (call) async {
      final args = call.arguments as Map<dynamic, dynamic>?;
      switch (call.method) {
        case 'platformInfo':
          return 'MockNativeCrypto';
        case 'getOrCreateIdentityKey':
          return {
            'publicJwkString': samplePubJwk,
            'signingPublicJwkString': samplePubJwk,
            'fingerprint': ZyroNativeCrypto.computeFingerprint(samplePubJwk),
          };
        case 'signRegistrationProof':
          return base64Encode(utf8.encode('sig:${args!['message']}'));
        case 'generateRandomBytes':
          return base64Encode(List<int>.filled((args!['length'] as int?) ?? 32, 7));
        case 'deriveAndEncrypt':
        case 'encryptAesGcmRaw':
          final payload = 'enc:${args!['aadBase64'] ?? ''}:${args['plaintextBase64']}';
          return {
            'ciphertext': base64Encode(utf8.encode(payload)),
            'iv': base64Encode(List<int>.filled(12, 1)),
          };
        case 'deriveAndDecrypt':
        case 'decryptAesGcmRaw':
          final ct = utf8.decode(base64Decode(args!['ciphertext'].toString()));
          final expectedPrefix = 'enc:${args['aadBase64'] ?? ''}:';
          if (!ct.startsWith(expectedPrefix)) {
            throw PlatformException(code: 'GCM_FAIL', message: 'AAD or key mismatch');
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

  test('ZyroNativeCrypto strictly validates public EC P-256 JWKs', () {
    expect(ZyroNativeCrypto.isValidPublicP256Jwk(samplePubJwk), isTrue);
    expect(ZyroNativeCrypto.isValidPublicP256Jwk('{"pending":true}'), isFalse);
    expect(ZyroNativeCrypto.isValidPublicP256Jwk('{"adminPortal":true}'), isFalse);
    expect(
      ZyroNativeCrypto.isValidPublicP256Jwk(
        '{"crv":"P-256","kty":"EC","x":"a","y":"b","d":"secret"}',
      ),
      isFalse,
    );
    expect(ZyroNativeCrypto.isValidPublicP256Jwk('not-json'), isFalse);
  });

  test('TOFU fingerprint check flags peer identity key changes', () async {
    final store = ZyroSecureKeyStore();
    final crypto = ZyroNativeCrypto(store);
    expect(await crypto.checkAndRecordPeerFingerprint('dev-1', samplePubJwk), isFalse);
    expect(await crypto.checkAndRecordPeerFingerprint('dev-1', samplePubJwk), isFalse);
    expect(await crypto.checkAndRecordPeerFingerprint('dev-1', rotatedPubJwk), isTrue);
  });

  test('Direct & group encrypt/decrypt and offline outbox persist cleanly', () async {
    final store = ZyroSecureKeyStore();
    final crypto = ZyroNativeCrypto(store);

    final dm = await crypto.encryptDirectMessage(
      plaintext: 'Hello ZYRO V2.2',
      conversationId: 'conv-1',
      peerPublicJwkString: samplePubJwk,
    );
    expect(dm.protocol, directE2eeProtocol);
    final plain = await crypto.decryptDirectMessage(
      ciphertext: dm.ciphertext,
      iv: dm.iv,
      conversationId: 'conv-1',
      protocol: dm.protocol,
      peerPublicJwkString: samplePubJwk,
    );
    expect(plain, 'Hello ZYRO V2.2');

    // Placeholder peer rejected
    expect(
      () => crypto.encryptDirectMessage(
        plaintext: 'test',
        conversationId: 'conv-1',
        peerPublicJwkString: '{"pending":true}',
      ),
      throwsArgumentError,
    );

    // Offline outbox
    await store.enqueueOutbox({'clientMessageId': 'm1', 'conversationId': 'conv-1'});
    expect((await store.loadOutbox()).length, 1);
    await store.removeOutbox('m1');
    expect(await store.loadOutbox(), isEmpty);
  });

  test('Media AAD binding rejects cross-conversation tampering', () async {
    final store = ZyroSecureKeyStore();
    final crypto = ZyroNativeCrypto(store);
    final enc = await crypto.encryptMediaBytes(
      plainBytes: Uint8List.fromList([1, 2, 3, 4]),
      conversationId: 'conv-A',
      senderDeviceId: 'dev-sender',
      recipients: const [
        RecipientDevice(userId: 'u1', deviceId: 'dev-recip', identityKeyPub: samplePubJwk),
      ],
    );

    final env = (enc['envelopes'] as List).first as Map<String, String>;
    // Matching AAD succeeds
    final ok = await crypto.decryptMediaBytes(
      ciphertextBytes: enc['ciphertextBytes'] as Uint8List,
      mediaIv: enc['iv'].toString(),
      expectedSha256: enc['sha256'].toString(),
      conversationId: 'conv-A',
      senderDeviceId: 'dev-sender',
      recipientDeviceId: 'dev-recip',
      senderPublicKeyJwk: samplePubJwk,
      wrappedKey: env['wrappedKey']!,
      wrapIv: env['wrapIv']!,
    );
    expect(ok, Uint8List.fromList([1, 2, 3, 4]));

    // Cross-conversation tamper fails AAD check
    expect(
      () => crypto.decryptMediaBytes(
        ciphertextBytes: enc['ciphertextBytes'] as Uint8List,
        mediaIv: enc['iv'].toString(),
        expectedSha256: enc['sha256'].toString(),
        conversationId: 'conv-B',
        senderDeviceId: 'dev-sender',
        recipientDeviceId: 'dev-recip',
        senderPublicKeyJwk: samplePubJwk,
        wrappedKey: env['wrappedKey']!,
        wrapIv: env['wrapIv']!,
      ),
      throwsA(isA<PlatformException>()),
    );
  });
}
