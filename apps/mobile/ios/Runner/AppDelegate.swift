import Flutter
import Security
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private let channelName = "com.zyro.connect/secure_keystore"
  private let serviceName = "com.zyro.connect.secure"

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)

    let channel = FlutterMethodChannel(
      name: channelName,
      binaryMessenger: engineBridge.applicationRegistrar.messenger()
    )
    channel.setMethodCallHandler { [weak self] call, result in
      guard let self = self else { return }
      let args = call.arguments as? [String: Any]
      switch call.method {
      case "put":
        guard let key = args?["key"] as? String, let value = args?["value"] as? String else {
          result(FlutterError(code: "ARG", message: "Missing key or value", details: nil))
          return
        }
        result(self.saveToKeychain(key: key, value: value))
      case "get":
        guard let key = args?["key"] as? String else {
          result(FlutterError(code: "ARG", message: "Missing key", details: nil))
          return
        }
        result(self.readFromKeychain(key: key))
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
  }

  private func saveToKeychain(key: String, value: String) -> Bool {
    let data = Data(value.utf8)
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

  private func readFromKeychain(key: String) -> String? {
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
    return String(data: data, encoding: .utf8)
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
