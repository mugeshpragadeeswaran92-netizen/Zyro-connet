import CryptoKit
import Flutter
import Security
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private let keystoreChannelName = "com.zyro.connect/secure_keystore"
  private let cryptoChannelName = "com.zyro.connect/native_crypto"
  private let serviceName = "com.zyro.connect.secure"
  private let identityPrivKey = "zyro_identity_ecdh_raw_v1"
  private let signingPrivKey = "zyro_identity_ecdsa_raw_v1"

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    let messenger = engineBridge.applicationRegistrar.messenger()

    let keystoreChannel = FlutterMethodChannel(name: keystoreChannelName, binaryMessenger: messenger)
    keystoreChannel.setMethodCallHandler { [weak self] call, result in
      guard let self = self else { return }
      let args = call.arguments as? [String: Any]
      switch call.method {
      case "put":
        guard let key = args?["key"] as? String, let value = args?["value"] as? String else {
          result(FlutterError(code: "ARG", message: "Missing key or value", details: nil))
          return
        }
        result(self.saveToKeychain(key: key, data: Data(value.utf8)))
      case "get":
        guard let key = args?["key"] as? String else {
          result(FlutterError(code: "ARG", message: "Missing key", details: nil))
          return
        }
        if let data = self.readDataFromKeychain(key: key) {
          result(String(data: data, encoding: .utf8))
        } else {
          result(nil)
        }
      case "delete":
        guard let key = args?["key"] as? String else {
          result(FlutterError(code: "ARG", message: "Missing key", details: nil))
          return
        }
        result(self.deleteFromKeychain(key: key))
      case "platformInfo":
        result("iOS Keychain (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly)")
      default:
        result(FlutterMethodNotImplemented)
      }
    }

    let cryptoChannel = FlutterMethodChannel(name: cryptoChannelName, binaryMessenger: messenger)
    cryptoChannel.setMethodCallHandler { [weak self] call, result in
      guard let self = self else { return }
      let args = call.arguments as? [String: Any]
      do {
        switch call.method {
        case "getOrCreateIdentityKey":
          result(try self.getOrCreateIdentityKey())
        case "signRegistrationProof":
          guard let msg = args?["message"] as? String else {
            result(FlutterError(code: "ARG", message: "Missing message", details: nil))
            return
          }
          let priv = try self.loadOrCreateSigningKey()
          let sig = try priv.signature(for: Data(msg.utf8))
          result(sig.rawRepresentation.base64EncodedString())
        case "deriveAndEncrypt":
          guard
            let peerJwk = args?["peerPublicJwkString"] as? String,
            let salt = args?["salt"] as? String,
            let info = args?["info"] as? String,
            let plainB64 = args?["plaintextBase64"] as? String,
            let plain = Data(base64Encoded: plainB64)
          else {
            result(FlutterError(code: "ARG", message: "Invalid deriveAndEncrypt arguments", details: nil))
            return
          }
          let aad = (args?["aadBase64"] as? String).flatMap { Data(base64Encoded: $0) }
          let key = try self.derivePairwiseSymmetricKey(peerJwk: peerJwk, salt: salt, info: info)
          result(try self.encryptAesGcm(key: key, plaintext: plain, aad: aad))
        case "deriveAndDecrypt":
          guard
            let peerJwk = args?["peerPublicJwkString"] as? String,
            let salt = args?["salt"] as? String,
            let info = args?["info"] as? String,
            let ctB64 = args?["ciphertext"] as? String,
            let ivB64 = args?["iv"] as? String,
            let ct = Data(base64Encoded: ctB64),
            let iv = Data(base64Encoded: ivB64)
          else {
            result(FlutterError(code: "ARG", message: "Invalid deriveAndDecrypt arguments", details: nil))
            return
          }
          let aad = (args?["aadBase64"] as? String).flatMap { Data(base64Encoded: $0) }
          let key = try self.derivePairwiseSymmetricKey(peerJwk: peerJwk, salt: salt, info: info)
          let plain = try self.decryptAesGcm(key: key, ciphertextWithTag: ct, iv: iv, aad: aad)
          result(plain.base64EncodedString())
        case "encryptAesGcmRaw":
          guard
            let keyB64 = args?["keyBase64"] as? String,
            let plainB64 = args?["plaintextBase64"] as? String,
            let keyData = Data(base64Encoded: keyB64),
            let plain = Data(base64Encoded: plainB64)
          else {
            result(FlutterError(code: "ARG", message: "Invalid encryptAesGcmRaw arguments", details: nil))
            return
          }
          let aad = (args?["aadBase64"] as? String).flatMap { Data(base64Encoded: $0) }
          result(try self.encryptAesGcm(key: SymmetricKey(data: keyData), plaintext: plain, aad: aad))
        case "decryptAesGcmRaw":
          guard
            let keyB64 = args?["keyBase64"] as? String,
            let ctB64 = args?["ciphertext"] as? String,
            let ivB64 = args?["iv"] as? String,
            let keyData = Data(base64Encoded: keyB64),
            let ct = Data(base64Encoded: ctB64),
            let iv = Data(base64Encoded: ivB64)
          else {
            result(FlutterError(code: "ARG", message: "Invalid decryptAesGcmRaw arguments", details: nil))
            return
          }
          let aad = (args?["aadBase64"] as? String).flatMap { Data(base64Encoded: $0) }
          let plain = try self.decryptAesGcm(key: SymmetricKey(data: keyData), ciphertextWithTag: ct, iv: iv, aad: aad)
          result(plain.base64EncodedString())
        case "generateRandomBytes":
          let length = args?["length"] as? Int ?? 32
          var bytes = [UInt8](repeating: 0, count: length)
          _ = SecRandomCopyBytes(kSecRandomDefault, length, &bytes)
          result(Data(bytes).base64EncodedString())
        case "platformInfo":
          result("Apple CryptoKit P-256 ECDH/ECDSA + HKDF-SHA-256 + AES-256-GCM (Keychain-backed)")
        default:
          result(FlutterMethodNotImplemented)
        }
      } catch {
        result(FlutterError(code: "CRYPTO_ERROR", message: error.localizedDescription, details: nil))
      }
    }
  }

  private func loadOrCreateAgreementKey() throws -> P256.KeyAgreement.PrivateKey {
    if let data = readDataFromKeychain(key: identityPrivKey) {
      return try P256.KeyAgreement.PrivateKey(rawRepresentation: data)
    }
    let key = P256.KeyAgreement.PrivateKey()
    _ = saveToKeychain(key: identityPrivKey, data: key.rawRepresentation)
    return key
  }

  private func loadOrCreateSigningKey() throws -> P256.Signing.PrivateKey {
    if let data = readDataFromKeychain(key: signingPrivKey) {
      return try P256.Signing.PrivateKey(rawRepresentation: data)
    }
    let key = P256.Signing.PrivateKey()
    _ = saveToKeychain(key: signingPrivKey, data: key.rawRepresentation)
    return key
  }

  private func base64UrlNoPad(_ data: Data) -> String {
    return data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  private func decodeBase64Url(_ str: String) throws -> Data {
    var b64 = str.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    while b64.count % 4 != 0 { b64.append("=") }
    guard let data = Data(base64Encoded: b64) else {
      throw NSError(domain: "ZyroCrypto", code: 1, userInfo: [NSLocalizedDescriptionKey: "Invalid base64url"])
    }
    return data
  }

  private func rawXYToCanonicalJwk(_ raw: Data) -> String {
    let x = base64UrlNoPad(raw.prefix(32))
    let y = base64UrlNoPad(raw.suffix(32))
    return "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"\(x)\",\"y\":\"\(y)\"}"
  }

  private func getOrCreateIdentityKey() throws -> [String: String] {
    let agree = try loadOrCreateAgreementKey()
    let sign = try loadOrCreateSigningKey()
    let canonical = rawXYToCanonicalJwk(agree.publicKey.rawRepresentation)
    let signCanonical = rawXYToCanonicalJwk(sign.publicKey.rawRepresentation)
    let digest = SHA256.hash(data: Data(canonical.utf8))
    let fp = digest.map { String(format: "%02x", $0) }.joined()
    return [
      "publicJwkString": canonical,
      "signingPublicJwkString": signCanonical,
      "fingerprint": fp,
    ]
  }

  private func derivePairwiseSymmetricKey(peerJwk: String, salt: String, info: String) throws -> SymmetricKey {
    if peerJwk.contains("\"pending\"") || peerJwk.contains("\"adminPortal\"") {
      throw NSError(domain: "ZyroCrypto", code: 2, userInfo: [NSLocalizedDescriptionKey: "Placeholder/adminPortal device rejected"])
    }
    guard
      let json = try JSONSerialization.jsonObject(with: Data(peerJwk.utf8)) as? [String: Any],
      json["d"] == nil,
      let kty = json["kty"] as? String, kty == "EC",
      let crv = json["crv"] as? String, crv == "P-256",
      let xStr = json["x"] as? String,
      let yStr = json["y"] as? String
    else {
      throw NSError(domain: "ZyroCrypto", code: 3, userInfo: [NSLocalizedDescriptionKey: "Invalid peer EC P-256 JWK"])
    }
    let raw = try decodeBase64Url(xStr) + decodeBase64Url(yStr)
    let peerPub = try P256.KeyAgreement.PublicKey(rawRepresentation: raw)
    let myPriv = try loadOrCreateAgreementKey()
    let shared = try myPriv.sharedSecretFromKeyAgreement(with: peerPub)
    return shared.hkdfDerivedSymmetricKey(
      using: SHA256.self,
      salt: Data(salt.utf8),
      sharedInfo: Data(info.utf8),
      outputByteCount: 32
    )
  }

  private func encryptAesGcm(key: SymmetricKey, plaintext: Data, aad: Data?) throws -> [String: String] {
    var ivBytes = [UInt8](repeating: 0, count: 12)
    _ = SecRandomCopyBytes(kSecRandomDefault, 12, &ivBytes)
    let nonce = try AES.GCM.Nonce(data: ivBytes)
    let sealed = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad ?? Data())
    let combined = sealed.ciphertext + sealed.tag
    return [
      "ciphertext": combined.base64EncodedString(),
      "iv": Data(ivBytes).base64EncodedString(),
    ]
  }

  private func decryptAesGcm(key: SymmetricKey, ciphertextWithTag: Data, iv: Data, aad: Data?) throws -> Data {
    guard ciphertextWithTag.count >= 16 else {
      throw NSError(domain: "ZyroCrypto", code: 4, userInfo: [NSLocalizedDescriptionKey: "Ciphertext too short"])
    }
    let nonce = try AES.GCM.Nonce(data: iv)
    let ct = ciphertextWithTag.dropLast(16)
    let tag = ciphertextWithTag.suffix(16)
    let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
    return try AES.GCM.open(box, using: key, authenticating: aad ?? Data())
  }

  private func saveToKeychain(key: String, data: Data) -> Bool {
    deleteFromKeychain(key: key)
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: serviceName,
      kSecAttrAccount as String: key,
      kSecValueData as String: data,
      kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
    ]
    return SecItemAdd(query as CFDictionary, nil) == errSecSuccess
  }

  private func readDataFromKeychain(key: String) -> Data? {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: serviceName,
      kSecAttrAccount as String: key,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess, let data = item as? Data else { return nil }
    return data
  }

  @discardableResult
  private func deleteFromKeychain(key: String) -> Bool {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: serviceName,
      kSecAttrAccount as String: key,
    ]
    let status = SecItemDelete(query as CFDictionary)
    return status == errSecSuccess || status == errSecItemNotFound
  }
}
