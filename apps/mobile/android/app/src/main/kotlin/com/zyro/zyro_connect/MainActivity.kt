package com.zyro.zyro_connect

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Base64
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import org.json.JSONObject
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class MainActivity : FlutterActivity() {
    private val KEYSTORE_CHANNEL = "com.zyro.connect/secure_keystore"
    private val CRYPTO_CHANNEL = "com.zyro.connect/native_crypto"
    private val KEY_ALIAS = "zyro_connect_master_aes_key_v1"
    private val PREFS_NAME = "zyro_encrypted_prefs_v1"
    private val IDENTITY_PRIV_KEY = "zyro_identity_ecdh_pkcs8_v1"
    private val IDENTITY_PUB_KEY = "zyro_identity_ecdh_pub_jwk_v1"
    private val SIGNING_PRIV_KEY = "zyro_identity_ecdsa_pkcs8_v1"
    private val SIGNING_PUB_KEY = "zyro_identity_ecdsa_pub_jwk_v1"
    private val secureRandom = SecureRandom()

    // NIST P-256 curve constants for strict imported public-key validation
    private val P256_P = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)
    private val P256_A = P256_P.subtract(BigInteger.valueOf(3))
    private val P256_B = BigInteger("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16)

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val messenger = flutterEngine.dartExecutor.binaryMessenger

        MethodChannel(messenger, KEYSTORE_CHANNEL).setMethodCallHandler { call, result ->
            try {
                when (call.method) {
                    "put" -> {
                        val key = call.argument<String>("key") ?: return@setMethodCallHandler result.error("ARG", "Missing key", null)
                        val value = call.argument<String>("value") ?: return@setMethodCallHandler result.error("ARG", "Missing value", null)
                        putEncrypted(key, value)
                        result.success(true)
                    }
                    "get" -> {
                        val key = call.argument<String>("key") ?: return@setMethodCallHandler result.error("ARG", "Missing key", null)
                        result.success(getDecrypted(key))
                    }
                    "delete" -> {
                        val key = call.argument<String>("key") ?: return@setMethodCallHandler result.error("ARG", "Missing key", null)
                        val committed = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit().remove(key).commit()
                        if (!committed) throw IllegalStateException("SharedPreferences commit failed on delete for key=$key")
                        result.success(true)
                    }
                    "getSecurityCapabilities" -> result.success(getSecurityCapabilities())
                    "platformInfo" -> result.success(buildPlatformInfo())
                    else -> result.notImplemented()
                }
            } catch (e: Exception) {
                result.error("KEYSTORE_ERROR", e.message, null)
            }
        }

        MethodChannel(messenger, CRYPTO_CHANNEL).setMethodCallHandler { call, result ->
            try {
                when (call.method) {
                    "getOrCreateIdentityKey" -> result.success(getOrCreateIdentityKey())
                    "getSecurityCapabilities" -> result.success(getSecurityCapabilities())
                    "signRegistrationProof" -> {
                        val msg = call.argument<String>("message") ?: return@setMethodCallHandler result.error("ARG", "Missing message", null)
                        result.success(signProof(msg))
                    }
                    "deriveAndEncrypt" -> {
                        val peerJwk = call.argument<String>("peerPublicJwkString") ?: return@setMethodCallHandler result.error("ARG", "Missing peerPublicJwkString", null)
                        val salt = call.argument<String>("salt") ?: return@setMethodCallHandler result.error("ARG", "Missing salt", null)
                        val info = call.argument<String>("info") ?: return@setMethodCallHandler result.error("ARG", "Missing info", null)
                        val plaintextB64 = call.argument<String>("plaintextBase64") ?: return@setMethodCallHandler result.error("ARG", "Missing plaintextBase64", null)
                        val aadB64 = call.argument<String>("aadBase64")
                        val keyBytes = derivePairwiseKey(peerJwk, salt, info)
                        val plain = Base64.decode(plaintextB64, Base64.NO_WRAP)
                        val aad = aadB64?.let { Base64.decode(it, Base64.NO_WRAP) }
                        try {
                            result.success(encryptAesGcm(keyBytes, plain, aad))
                        } finally {
                            Arrays.fill(keyBytes, 0.toByte())
                            Arrays.fill(plain, 0.toByte())
                        }
                    }
                    "deriveAndDecrypt" -> {
                        val peerJwk = call.argument<String>("peerPublicJwkString") ?: return@setMethodCallHandler result.error("ARG", "Missing peerPublicJwkString", null)
                        val salt = call.argument<String>("salt") ?: return@setMethodCallHandler result.error("ARG", "Missing salt", null)
                        val info = call.argument<String>("info") ?: return@setMethodCallHandler result.error("ARG", "Missing info", null)
                        val ciphertextB64 = call.argument<String>("ciphertext") ?: return@setMethodCallHandler result.error("ARG", "Missing ciphertext", null)
                        val ivB64 = call.argument<String>("iv") ?: return@setMethodCallHandler result.error("ARG", "Missing iv", null)
                        val aadB64 = call.argument<String>("aadBase64")
                        val keyBytes = derivePairwiseKey(peerJwk, salt, info)
                        val plain = try {
                            decryptAesGcm(
                                keyBytes,
                                Base64.decode(ciphertextB64, Base64.NO_WRAP),
                                Base64.decode(ivB64, Base64.NO_WRAP),
                                aadB64?.let { Base64.decode(it, Base64.NO_WRAP) },
                            )
                        } finally {
                            Arrays.fill(keyBytes, 0.toByte())
                        }
                        try {
                            result.success(Base64.encodeToString(plain, Base64.NO_WRAP))
                        } finally {
                            Arrays.fill(plain, 0.toByte())
                        }
                    }
                    "encryptAesGcmRaw" -> {
                        val keyB64 = call.argument<String>("keyBase64") ?: return@setMethodCallHandler result.error("ARG", "Missing keyBase64", null)
                        val plaintextB64 = call.argument<String>("plaintextBase64") ?: return@setMethodCallHandler result.error("ARG", "Missing plaintextBase64", null)
                        val aadB64 = call.argument<String>("aadBase64")
                        val keyBytes = Base64.decode(keyB64, Base64.NO_WRAP)
                        val plain = Base64.decode(plaintextB64, Base64.NO_WRAP)
                        try {
                            result.success(encryptAesGcm(keyBytes, plain, aadB64?.let { Base64.decode(it, Base64.NO_WRAP) }))
                        } finally {
                            Arrays.fill(keyBytes, 0.toByte())
                            Arrays.fill(plain, 0.toByte())
                        }
                    }
                    "decryptAesGcmRaw" -> {
                        val keyB64 = call.argument<String>("keyBase64") ?: return@setMethodCallHandler result.error("ARG", "Missing keyBase64", null)
                        val ciphertextB64 = call.argument<String>("ciphertext") ?: return@setMethodCallHandler result.error("ARG", "Missing ciphertext", null)
                        val ivB64 = call.argument<String>("iv") ?: return@setMethodCallHandler result.error("ARG", "Missing iv", null)
                        val aadB64 = call.argument<String>("aadBase64")
                        val keyBytes = Base64.decode(keyB64, Base64.NO_WRAP)
                        val plain = try {
                            decryptAesGcm(
                                keyBytes,
                                Base64.decode(ciphertextB64, Base64.NO_WRAP),
                                Base64.decode(ivB64, Base64.NO_WRAP),
                                aadB64?.let { Base64.decode(it, Base64.NO_WRAP) },
                            )
                        } finally {
                            Arrays.fill(keyBytes, 0.toByte())
                        }
                        try {
                            result.success(Base64.encodeToString(plain, Base64.NO_WRAP))
                        } finally {
                            Arrays.fill(plain, 0.toByte())
                        }
                    }
                    "generateRandomBytes" -> {
                        val length = call.argument<Int>("length") ?: 32
                        if (length < 1 || length > 1024) {
                            return@setMethodCallHandler result.error("ARG", "Random byte length must be between 1 and 1024", null)
                        }
                        val buf = ByteArray(length)
                        try {
                            secureRandom.nextBytes(buf)
                            result.success(Base64.encodeToString(buf, Base64.NO_WRAP))
                        } finally {
                            Arrays.fill(buf, 0.toByte())
                        }
                    }
                    "platformInfo" -> result.success(buildPlatformInfo())
                    else -> result.notImplemented()
                }
            } catch (e: Exception) {
                result.error("CRYPTO_ERROR", e.message, null)
            }
        }
    }

    private fun getSecurityCapabilities(): Map<String, Any> {
        val masterKey = getOrCreateMasterKey()
        var hardwareBacked = false
        var securityLevel = "UNKNOWN"
        try {
            val factory = SecretKeyFactory.getInstance(masterKey.algorithm, "AndroidKeyStore")
            val info = factory.getKeySpec(masterKey, KeyInfo::class.java) as KeyInfo
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                securityLevel = when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> "STRONGBOX"
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TRUSTED_ENVIRONMENT"
                    KeyProperties.SECURITY_LEVEL_SOFTWARE -> "SOFTWARE"
                    else -> "UNKNOWN_SECURE"
                }
                hardwareBacked = info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX ||
                    info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
            } else {
                @Suppress("DEPRECATION")
                hardwareBacked = info.isInsideSecureHardware
                securityLevel = if (hardwareBacked) "SECURE_HARDWARE" else "SOFTWARE"
            }
        } catch (_: Exception) {
            hardwareBacked = false
            securityLevel = "UNKNOWN"
        }

        return mapOf(
            "platform" to "android",
            "androidApiLevel" to Build.VERSION.SDK_INT,
            "keystoreType" to "AndroidKeyStore (AES-256-GCM master wrapping key)",
            "masterKeyHardwareBacked" to hardwareBacked,
            "masterKeySecurityLevel" to securityLevel,
            // EC P-256 identity private keys are wrapped at rest by AndroidKeyStore AES-256-GCM
            // for API 23+ compatibility; native non-exportable PURPOSE_AGREE_KEY requires API 31+.
            "identityKeyNonExportableInHardware" to false,
            "androidKeystoreEcAgreeSupported" to (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S),
            "secureEnclaveSupported" to false,
        )
    }

    private fun buildPlatformInfo(): String {
        val caps = getSecurityCapabilities()
        val level = caps["masterKeySecurityLevel"]
        return "Android JCA EC P-256 ECDH/ECDSA + HKDF-SHA-256 + AES-256-GCM (AndroidKeyStore master=$level)"
    }

    private fun getOrCreateMasterKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = ks.getKey(KEY_ALIAS, null)
        if (existing is SecretKey) return existing

        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        gen.init(spec)
        return gen.generateKey()
    }

    private fun putEncrypted(name: String, plaintext: String) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateMasterKey())
        val iv = cipher.iv
        val plainBytes = plaintext.toByteArray(Charsets.UTF_8)
        val ciphertext = try {
            cipher.doFinal(plainBytes)
        } finally {
            Arrays.fill(plainBytes, 0.toByte())
        }
        val encoded = Base64.encodeToString(iv, Base64.NO_WRAP) + "." + Base64.encodeToString(ciphertext, Base64.NO_WRAP)
        val committed = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit().putString(name, encoded).commit()
        if (!committed) {
            throw IllegalStateException("AndroidKeyStore persistence failed: SharedPreferences.commit() returned false for $name")
        }
        val readBack = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getString(name, null)
        if (readBack != encoded) {
            throw IllegalStateException("AndroidKeyStore persistence verification mismatch for $name")
        }
    }

    private fun getDecrypted(name: String): String? {
        val encoded = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getString(name, null) ?: return null
        val parts = encoded.split(".")
        if (parts.size != 2) {
            throw IllegalStateException("Corrupted encrypted storage record for key=$name")
        }
        val iv = Base64.decode(parts[0], Base64.NO_WRAP)
        val ciphertext = Base64.decode(parts[1], Base64.NO_WRAP)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateMasterKey(), GCMParameterSpec(128, iv))
        val plainBytes = cipher.doFinal(ciphertext)
        return try {
            String(plainBytes, Charsets.UTF_8)
        } finally {
            Arrays.fill(plainBytes, 0.toByte())
        }
    }

    private fun generateP256KeyPair(): KeyPair {
        val gen = KeyPairGenerator.getInstance("EC")
        gen.initialize(ECGenParameterSpec("secp256r1"), secureRandom)
        return gen.generateKeyPair()
    }

    private fun toFixed32Bytes(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        if (raw.size == 32) return raw
        val out = ByteArray(32)
        if (raw.size > 32) {
            System.arraycopy(raw, raw.size - 32, out, 0, 32)
        } else {
            System.arraycopy(raw, 0, out, 32 - raw.size, raw.size)
        }
        return out
    }

    private fun isPointOnP256Curve(x: BigInteger, y: BigInteger): Boolean {
        if (x.signum() < 0 || x >= P256_P || y.signum() < 0 || y >= P256_P) return false
        val lhs = y.modPow(BigInteger.valueOf(2), P256_P)
        val rhs = x.modPow(BigInteger.valueOf(3), P256_P)
            .add(P256_A.multiply(x))
            .add(P256_B)
            .mod(P256_P)
        return lhs == rhs
    }

    private fun base64UrlNoPad(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

    private fun decodeBase64Url(s: String): ByteArray =
        Base64.decode(s, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

    private fun ecPublicKeyToCanonicalJwk(pub: ECPublicKey): String {
        val x = base64UrlNoPad(toFixed32Bytes(pub.w.affineX))
        val y = base64UrlNoPad(toFixed32Bytes(pub.w.affineY))
        return JSONObject()
            .put("crv", "P-256")
            .put("kty", "EC")
            .put("x", x)
            .put("y", y)
            .toString()
    }

    private fun sha256Hex(text: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun getOrCreateIdentityKey(): Map<String, String> {
        var pubJwk = getDecrypted(IDENTITY_PUB_KEY)
        var privB64 = getDecrypted(IDENTITY_PRIV_KEY)
        // Fail closed rather than silently regenerating identity if pub exists without priv
        if (pubJwk != null && privB64 == null) {
            throw IllegalStateException("KEYSTORE_PERSISTENCE_CORRUPT: Identity public key exists but private key is missing. Refusing silent key regeneration.")
        }
        if (pubJwk == null && privB64 != null) {
            throw IllegalStateException("KEYSTORE_PERSISTENCE_CORRUPT: Identity private key exists without public key metadata. Refusing silent overwrite.")
        }
        if (pubJwk == null || privB64 == null) {
            val kp = generateP256KeyPair()
            val encodedPriv = kp.private.encoded
            pubJwk = ecPublicKeyToCanonicalJwk(kp.public as ECPublicKey)
            privB64 = try {
                Base64.encodeToString(encodedPriv, Base64.NO_WRAP)
            } finally {
                Arrays.fill(encodedPriv, 0.toByte())
            }
            putEncrypted(IDENTITY_PRIV_KEY, privB64)
            putEncrypted(IDENTITY_PUB_KEY, pubJwk)
        }

        var signPubJwk = getDecrypted(SIGNING_PUB_KEY)
        var signPrivB64 = getDecrypted(SIGNING_PRIV_KEY)
        if (signPubJwk != null && signPrivB64 == null) {
            throw IllegalStateException("KEYSTORE_PERSISTENCE_CORRUPT: Signing public key exists but private key is missing. Refusing silent key regeneration.")
        }
        if (signPubJwk == null && signPrivB64 != null) {
            throw IllegalStateException("KEYSTORE_PERSISTENCE_CORRUPT: Signing private key exists without public key metadata. Refusing silent overwrite.")
        }
        if (signPubJwk == null || signPrivB64 == null) {
            val skp = generateP256KeyPair()
            val encodedPriv = skp.private.encoded
            signPubJwk = ecPublicKeyToCanonicalJwk(skp.public as ECPublicKey)
            signPrivB64 = try {
                Base64.encodeToString(encodedPriv, Base64.NO_WRAP)
            } finally {
                Arrays.fill(encodedPriv, 0.toByte())
            }
            putEncrypted(SIGNING_PRIV_KEY, signPrivB64)
            putEncrypted(SIGNING_PUB_KEY, signPubJwk)
        }

        val parsed = JSONObject(pubJwk)
        val canonical = """{"crv":"P-256","kty":"EC","x":"${parsed.getString("x")}","y":"${parsed.getString("y")}"}"""
        return mapOf(
            "publicJwkString" to canonical,
            "signingPublicJwkString" to signPubJwk,
            "fingerprint" to sha256Hex(canonical),
        )
    }

    private fun loadPrivateKey(prefKey: String): PrivateKey {
        getOrCreateIdentityKey()
        val privB64 = getDecrypted(prefKey) ?: throw IllegalStateException("Missing private key in secure store")
        val der = Base64.decode(privB64, Base64.NO_WRAP)
        return try {
            val kf = KeyFactory.getInstance("EC")
            kf.generatePrivate(PKCS8EncodedKeySpec(der))
        } finally {
            Arrays.fill(der, 0.toByte())
        }
    }

    private fun signProof(message: String): String {
        val priv = loadPrivateKey(SIGNING_PRIV_KEY)
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(priv, secureRandom)
        sig.update(message.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(sig.sign(), Base64.NO_WRAP)
    }

    private fun importPeerPublicKey(jwkString: String): PublicKey {
        if (jwkString.contains("\"pending\"") || jwkString.contains("\"adminPortal\"")) {
            throw IllegalArgumentException("Placeholder/adminPortal device cannot participate in E2EE.")
        }
        val jwk = JSONObject(jwkString)
        if (jwk.has("d")) throw IllegalArgumentException("Refusing JWK containing private scalar d.")
        if (jwk.getString("kty") != "EC" || jwk.getString("crv") != "P-256") {
            throw IllegalArgumentException("Unsupported key type or curve; expected EC P-256.")
        }
        val xBytes = decodeBase64Url(jwk.getString("x"))
        val yBytes = decodeBase64Url(jwk.getString("y"))
        if (xBytes.size != 32 || yBytes.size != 32) {
            throw IllegalArgumentException("Invalid P-256 coordinate length; expected 32 bytes each.")
        }
        val x = BigInteger(1, xBytes)
        val y = BigInteger(1, yBytes)
        if (!isPointOnP256Curve(x, y)) {
            throw IllegalArgumentException("Imported EC public key point is NOT on the NIST P-256 curve.")
        }
        val params = AlgorithmParameters.getInstance("EC").apply {
            init(ECGenParameterSpec("secp256r1"))
        }
        val ecSpec = params.getParameterSpec(ECParameterSpec::class.java)
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), ecSpec))
    }

    private fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int = 32): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        val effectiveSalt = if (salt.isEmpty()) ByteArray(32) else salt
        mac.init(SecretKeySpec(effectiveSalt, "HmacSHA256"))
        val prk = mac.doFinal(ikm)
        val okm = ByteArray(length)
        var t = ByteArray(0)
        try {
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            var offset = 0
            var counter = 1
            while (offset < length) {
                mac.reset()
                mac.update(t)
                mac.update(info)
                mac.update(counter.toByte())
                t = mac.doFinal()
                val copyLen = minOf(t.size, length - offset)
                System.arraycopy(t, 0, okm, offset, copyLen)
                offset += copyLen
                counter++
            }
            return okm
        } finally {
            Arrays.fill(prk, 0.toByte())
            Arrays.fill(t, 0.toByte())
        }
    }

    private fun derivePairwiseKey(peerJwkString: String, saltText: String, infoText: String): ByteArray {
        val myPriv = loadPrivateKey(IDENTITY_PRIV_KEY)
        val peerPub = importPeerPublicKey(peerJwkString)
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(myPriv)
        ka.doPhase(peerPub, true)
        val sharedSecret = ka.generateSecret()
        return try {
            hkdfSha256(
                sharedSecret,
                saltText.toByteArray(Charsets.UTF_8),
                infoText.toByteArray(Charsets.UTF_8),
                32,
            )
        } finally {
            Arrays.fill(sharedSecret, 0.toByte())
        }
    }

    private fun encryptAesGcm(keyBytes: ByteArray, plaintext: ByteArray, aad: ByteArray?): Map<String, String> {
        val iv = ByteArray(12)
        secureRandom.nextBytes(iv)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, iv))
        if (aad != null && aad.isNotEmpty()) cipher.updateAAD(aad)
        val ct = cipher.doFinal(plaintext)
        return mapOf(
            "ciphertext" to Base64.encodeToString(ct, Base64.NO_WRAP),
            "iv" to Base64.encodeToString(iv, Base64.NO_WRAP),
        )
    }

    private fun decryptAesGcm(keyBytes: ByteArray, ciphertext: ByteArray, iv: ByteArray, aad: ByteArray?): ByteArray {
        if (iv.size != 12) throw IllegalArgumentException("Invalid AES-GCM IV length; expected 12 bytes.")
        if (ciphertext.size < 16) throw IllegalArgumentException("Invalid AES-GCM ciphertext; too short for auth tag.")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, iv))
        if (aad != null && aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(ciphertext)
    }
}
