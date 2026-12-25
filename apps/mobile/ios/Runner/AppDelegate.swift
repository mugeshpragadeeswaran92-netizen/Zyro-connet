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
  private let identityMarkerKey = "zyro_identity_ecdh_exists_v1"
  private let signingMarkerKey = "zyro_identity_ecdsa_exists_v1"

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
      do {
        switch call.method {
        case "put":
          guard let key = args?["key"] as? String, let value = args?["value"] as? String else {
            result(FlutterError(code: "ARG", message: "Missing key or value", details: nil))
            return
          }
          try self.saveToKeychain(
            key: key,
            data: Data(value.utf8),
            accessibility: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
          )
          result(true)
        case "get":
          guard let key = args?["key"] as? String else {
            result(FlutterError(code: "ARG", message: "Missing key", details: nil))
            return
          }
          if let data = try self.readDataFromKeychain(key: key) {
            result(String(data: data, encoding: .utf8))
          } else {
            result(nil)
          }
        case "delete":
          guard let key = args?["key"] as? String else {
            result(FlutterError(code: "ARG", message: "Missing key", details: nil))
            return
          }
          try self.deleteFromKeychain(key: key)
          result(true)
        case "getSecurityCapabilities":
          result(self.securityCapabilities())
        case "platformInfo":
          result("iOS Keychain (kSecAttrAccessibleWhenUnlockedThisDeviceOnly, SecureEnclave.isAvailable=\(SecureEnclave.isAvailable))")
        default:
          result(FlutterMethodNotImplemented)
        }
      } catch {
        result(FlutterError(code: "KEYCHAIN_ERROR", message: error.localizedDescription, details: nil))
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
        case "getSecurityCapabilities":
          result(self.securityCapabilities())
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
          guard length >= 1 && length <= 1024 else {
            result(FlutterError(code: "ARG", message: "Random byte length must be between 1 and 1024", details: nil))
            return
          }
          var bytes = [UInt8](repeating: 0, count: length)
          let status = SecRandomCopyBytes(kSecRandomDefault, length, &bytes)
          guard status == errSecSuccess else {
            result(FlutterError(code: "RNG_ERROR", message: "SecRandomCopyBytes failed with OSStatus \(status)", details: nil))
            return
          }
          let encoded = Data(bytes).base64EncodedString()
          bytes.resetBytes(in: 0..<bytes.count)
          result(encoded)
        case "platformInfo":
          result("Apple CryptoKit P-256 ECDH/ECDSA + HKDF-SHA-256 + AES-256-GCM (Keychain WhenUnlockedThisDeviceOnly; SecureEnclave.isAvailable=\(SecureEnclave.isAvailable))")
        default:
          result(FlutterMethodNotImplemented)
        }
      } catch {
        result(FlutterError(code: "CRYPTO_ERROR", message: error.localizedDescription, details: nil))
      }
    }
  }

  private func securityCapabilities() -> [String: Any] {
    return [
      "platform": "ios",
      "keystoreType": "iOS Keychain (kSecAttrAccessibleWhenUnlockedThisDeviceOnly)",
      // CryptoKit P256.KeyAgreement keys stored as raw bytes in Keychain are NOT Secure Enclave-bound.
      "masterKeyHardwareBacked": false,
      "masterKeySecurityLevel": "KEYCHAIN_DEVICE_ONLY",
      "identityKeyNonExportableInHardware": false,
      "secureEnclaveSupported": SecureEnclave.isAvailable,
      "iosAccessibility": "kSecAttrAccessibleWhenUnlockedThisDeviceOnly",
    ]
  }

  private func loadOrCreateAgreementKey() throws -> P256.KeyAgreement.PrivateKey {
    if let data = try readDataFromKeychain(key: identityPrivKey) {
      return try P256.KeyAgreement.PrivateKey(rawRepresentation: data)
    }
    if UserDefaults.standard.bool(forKey: identityMarkerKey) {
      throw NSError(
        domain: "ZyroKeychain",
        code: 100,
        userInfo: [NSLocalizedDescriptionKey: "KEYCHAIN_PERSISTENCE_CORRUPT: Existing identity key marker found but private key missing from Keychain. Refusing silent key regeneration."]
      )
    }
    let key = P256.KeyAgreement.PrivateKey()
    try saveToKeychain(
      key: identityPrivKey,
      data: key.rawRepresentation,
      accessibility: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    )
    UserDefaults.standard.set(true, forKey: identityMarkerKey)
    return key
  }

  private func loadOrCreateSigningKey() throws -> P256.Signing.PrivateKey {
    if let data = try readDataFromKeychain(key: signingPrivKey) {
      return try P256.Signing.PrivateKey(rawRepresentation: data)
    }
    if UserDefaults.standard.bool(forKey: signingMarkerKey) {
      throw NSError(
        domain: "ZyroKeychain",
        code: 101,
        userInfo: [NSLocalizedDescriptionKey: "KEYCHAIN_PERSISTENCE_CORRUPT: Existing signing key marker found but private key missing from Keychain. Refusing silent key regeneration."]
      )
    }
    let key = P256.Signing.PrivateKey()
    try saveToKeychain(
      key: signingPrivKey,
      data: key.rawRepresentation,
      accessibility: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    )
    UserDefaults.standard.set(true, forKey: signingMarkerKey)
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
    let xData = try decodeBase64Url(xStr)
    let yData = try decodeBase64Url(yStr)
    guard xData.count == 32 && yData.count == 32 else {
      throw NSError(domain: "ZyroCrypto", code: 5, userInfo: [NSLocalizedDescriptionKey: "Invalid P-256 coordinate length; expected 32 bytes each"])
    }
    // CryptoKit P256.KeyAgreement.PublicKey(rawRepresentation:) validates the point lies on P-256
    let peerPub = try P256.KeyAgreement.PublicKey(rawRepresentation: xData + yData)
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
    let status = SecRandomCopyBytes(kSecRandomDefault, 12, &ivBytes)
    guard status == errSecSuccess else {
      throw NSError(domain: "ZyroCrypto", code: 6, userInfo: [NSLocalizedDescriptionKey: "SecRandomCopyBytes failed with OSStatus \(status)"])
    }
    let nonce = try AES.GCM.Nonce(data: ivBytes)
    let sealed = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad ?? Data())
    let combined = sealed.ciphertext + sealed.tag
    return [
      "ciphertext": combined.base64EncodedString(),
      "iv": Data(ivBytes).base64EncodedString(),
    ]
  }

  private func decryptAesGcm(key: SymmetricKey, ciphertextWithTag: Data, iv: Data, aad: Data?) throws -> Data {
    guard iv.count == 12 else {
      throw NSError(domain: "ZyroCrypto", code: 7, userInfo: [NSLocalizedDescriptionKey: "Invalid AES-GCM IV length; expected 12 bytes"])
    }
    guard ciphertextWithTag.count >= 16 else {
      throw NSError(domain: "ZyroCrypto", code: 4, userInfo: [NSLocalizedDescriptionKey: "Ciphertext too short"])
    }
    let nonce = try AES.GCM.Nonce(data: iv)
    let ct = ciphertextWithTag.dropLast(16)
    let tag = ciphertextWithTag.suffix(16)
    let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
    return try AES.GCM.open(box, using: key, authenticating: aad ?? Data())
  }

  private func saveToKeychain(key: String, data: Data, accessibility: CFString) throws {
    try deleteFromKeychain(key: key)
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: serviceName,
      kSecAttrAccount as String: key,
      kSecValueData as String: data,
      kSecAttrAccessible as String: accessibility,
    ]
    let status = SecItemAdd(query as CFDictionary, nil)
    guard status == errSecSuccess else {
      throw NSError(domain: "ZyroKeychain", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "SecItemAdd failed with OSStatus \(status) for key=\(key)"])
    }
    guard let readBack = try readDataFromKeychain(key: key), readBack == data else {
      throw NSError(domain: "ZyroKeychain", code: -1, userInfo: [NSLocalizedDescriptionKey: "Keychain persistence verification failed for key=\(key)"])
    }
  }

  private func readDataFromKeychain(key: String) throws -> Data? {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: serviceName,
      kSecAttrAccount as String: key,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound {
      return nil
    }
    guard status == errSecSuccess, let data = item as? Data else {
      throw NSError(domain: "ZyroKeychain", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "SecItemCopyMatching failed with OSStatus \(status) for key=\(key)"])
    }
    return data
  }

  private func deleteFromKeychain(key: String) throws {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: serviceName,
      kSecAttrAccount as String: key,
    ]
    let status = SecItemDelete(query as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw NSError(domain: "ZyroKeychain", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "SecItemDelete failed with OSStatus \(status) for key=\(key)"])
    }
  }
}
