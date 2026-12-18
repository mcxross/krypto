@file:Suppress("OPT_IN_USAGE")

package xyz.mcxross.krypto.core

import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.JsAny

@OptIn(ExperimentalWasmJsInterop::class)
internal external interface KryptoCoreWasmExports : JsAny {
  fun ed25519_generate_keypair(): JsUint8Array

  fun ed25519_public_key_from_private(privateKey: JsUint8Array): JsUint8Array

  fun ed25519_sign(privateKey: JsUint8Array, message: JsUint8Array): JsUint8Array

  fun ed25519_verify(
    publicKey: JsUint8Array,
    message: JsUint8Array,
    signature: JsUint8Array,
  ): Boolean

  fun ed25519_verify_batch(encodedBatch: JsUint8Array): Boolean

  fun secp256k1_generate_keypair(): JsUint8Array

  fun secp256k1_public_key_from_private(privateKey: JsUint8Array): JsUint8Array

  fun secp256k1_public_key_uncompressed(privateKey: JsUint8Array): JsUint8Array

  fun secp256k1_sign(privateKey: JsUint8Array, message: JsUint8Array): JsUint8Array

  fun secp256k1_verify(
    publicKey: JsUint8Array,
    message: JsUint8Array,
    signature: JsUint8Array,
  ): Boolean

  fun secp256k1_sign_sha3_256(privateKey: JsUint8Array, message: JsUint8Array): JsUint8Array

  fun secp256k1_verify_sha3_256(
    publicKey: JsUint8Array,
    message: JsUint8Array,
    signature: JsUint8Array,
  ): Boolean

  fun secp256k1_sign_recoverable(privateKey: JsUint8Array, message: JsUint8Array): JsUint8Array

  fun secp256k1_recover_public_key(message: JsUint8Array, signature: JsUint8Array): JsUint8Array

  fun secp256k1_sign_recoverable_keccak256(
    privateKey: JsUint8Array,
    message: JsUint8Array,
  ): JsUint8Array

  fun secp256k1_recover_public_key_keccak256(
    message: JsUint8Array,
    signature: JsUint8Array,
  ): JsUint8Array

  fun secp256r1_generate_keypair(): JsUint8Array

  fun secp256r1_public_key_from_private(privateKey: JsUint8Array): JsUint8Array

  fun secp256r1_normalize_public_key(publicKey: JsUint8Array, compressed: Boolean): JsUint8Array

  fun secp256r1_sign(privateKey: JsUint8Array, message: JsUint8Array): JsUint8Array

  fun secp256r1_verify(
    publicKey: JsUint8Array,
    message: JsUint8Array,
    signature: JsUint8Array,
  ): Boolean

  fun secp256r1_sign_sha3_256(privateKey: JsUint8Array, message: JsUint8Array): JsUint8Array

  fun secp256r1_verify_sha3_256(
    publicKey: JsUint8Array,
    message: JsUint8Array,
    signature: JsUint8Array,
  ): Boolean

  fun secp256r1_sign_recoverable(privateKey: JsUint8Array, message: JsUint8Array): JsUint8Array

  fun secp256r1_recover_public_key(message: JsUint8Array, signature: JsUint8Array): JsUint8Array

  fun sha256(message: JsUint8Array): JsUint8Array

  fun sha512(message: JsUint8Array): JsUint8Array

  fun sha3_256(message: JsUint8Array): JsUint8Array

  fun sha3_512(message: JsUint8Array): JsUint8Array

  fun keccak256(message: JsUint8Array): JsUint8Array

  fun blake2b256(message: JsUint8Array): JsUint8Array

  fun hmac_sha3_256_digest(key: JsUint8Array, message: JsUint8Array): JsUint8Array

  fun hkdf_sha3_256_expand(
    ikm: JsUint8Array,
    salt: JsUint8Array,
    info: JsUint8Array,
    outputLength: Int,
  ): JsUint8Array

  fun aes_256_gcm_encrypt(
    key: JsUint8Array,
    nonce: JsUint8Array,
    plaintext: JsUint8Array,
    aad: JsUint8Array,
  ): JsUint8Array

  fun aes_256_gcm_decrypt(
    key: JsUint8Array,
    nonce: JsUint8Array,
    ciphertext: JsUint8Array,
    aad: JsUint8Array,
  ): JsUint8Array

  fun secure_random_bytes(length: Int): JsUint8Array

  fun mnemonic_generate(wordCount: Int): String

  fun mnemonic_validate(phrase: String): Boolean

  fun mnemonic_to_seed(phrase: String, passphrase: String): JsUint8Array

  fun mnemonic_derive_private_key(
    phrase: String,
    passphrase: String,
    schemeOrdinal: Int,
    path: String,
  ): JsUint8Array

  fun mnemonic_derive_public_key(
    phrase: String,
    passphrase: String,
    schemeOrdinal: Int,
    path: String,
  ): JsUint8Array

  fun mnemonic_derive_keypair(
    phrase: String,
    passphrase: String,
    schemeOrdinal: Int,
    path: String,
  ): JsUint8Array
}

private inline fun <T> withCoreErrors(block: (KryptoCoreWasmExports) -> T): T {
  try {
    return block(kryptoWasmExports)
  } catch (error: Throwable) {
    throw decodeCoreException(extractJsErrorMessage(error))
  }
}

private fun decodeCoreException(rawMessage: String): KryptoCoreException {
  if (!rawMessage.startsWith("KRYPTO_ERR|")) {
    return KryptoCoreException.General(rawMessage)
  }
  val parts = rawMessage.split('|', limit = 3)
  return when (parts.getOrNull(1)) {
    "INVALID_INPUT" -> KryptoCoreException.InvalidInput()
    "INVALID_SIGNATURE" -> KryptoCoreException.InvalidSignature()
    "INPUT_TOO_SHORT" ->
      KryptoCoreException.InputTooShort(parts.getOrNull(2)?.toULongOrNull() ?: 0uL)
    "INPUT_TOO_LONG" -> KryptoCoreException.InputTooLong(parts.getOrNull(2)?.toULongOrNull() ?: 0uL)
    "INPUT_LENGTH_WRONG" ->
      KryptoCoreException.InputLengthWrong(parts.getOrNull(2)?.toULongOrNull() ?: 0uL)
    "GENERAL" -> KryptoCoreException.General(parts.getOrNull(2) ?: "")
    else -> KryptoCoreException.General(rawMessage)
  }
}

private fun JsUint8Array.decodeKeyPair(): KeyPairBytes {
  val reader = WasmByteReader(toKotlinByteArray())
  return KeyPairBytes(
    publicKey = reader.readBytes(),
    privateKey = reader.readBytes(),
  )
}

private fun SignatureScheme.toOrdinal(): Int =
  when (this) {
    SignatureScheme.ED25519 -> 0
    SignatureScheme.SECP256K1 -> 1
    SignatureScheme.SECP256R1 -> 2
    SignatureScheme.ML_DSA65 -> 3
  }

// --- Ed25519 ---

public actual fun ed25519GenerateKeypair(): KeyPairBytes = withCoreErrors {
  it.ed25519_generate_keypair().decodeKeyPair()
}

@Throws(KryptoCoreException::class)
public actual fun ed25519PublicKeyFromPrivate(privateKey: ByteArray): ByteArray = withCoreErrors {
  it.ed25519_public_key_from_private(privateKey.toJsUint8Array()).toKotlinByteArray()
}

@Throws(KryptoCoreException::class)
public actual fun ed25519Sign(privateKey: ByteArray, message: ByteArray): ByteArray =
  withCoreErrors {
    it.ed25519_sign(privateKey.toJsUint8Array(), message.toJsUint8Array()).toKotlinByteArray()
  }

@Throws(KryptoCoreException::class)
public actual fun ed25519Verify(
  publicKey: ByteArray,
  message: ByteArray,
  signature: ByteArray,
): Boolean = withCoreErrors {
  it.ed25519_verify(
    publicKey.toJsUint8Array(),
    message.toJsUint8Array(),
    signature.toJsUint8Array(),
  )
}

@Throws(KryptoCoreException::class)
public actual fun ed25519VerifyBatch(
  publicKeys: List<ByteArray>,
  messages: List<ByteArray>,
  signatures: List<ByteArray>,
): Boolean = withCoreErrors { exports ->
  val writer = WasmByteWriter()
  writer.writeVecBytes(publicKeys)
  writer.writeVecBytes(messages)
  writer.writeVecBytes(signatures)
  exports.ed25519_verify_batch(writer.toJsUint8Array())
}

// --- Secp256k1 ---

public actual fun secp256k1GenerateKeypair(): KeyPairBytes = withCoreErrors {
  it.secp256k1_generate_keypair().decodeKeyPair()
}

@Throws(KryptoCoreException::class)
public actual fun secp256k1PublicKeyFromPrivate(privateKey: ByteArray): ByteArray = withCoreErrors {
  it.secp256k1_public_key_from_private(privateKey.toJsUint8Array()).toKotlinByteArray()
}

@Throws(KryptoCoreException::class)
public actual fun secp256k1PublicKeyUncompressed(privateKey: ByteArray): ByteArray =
  withCoreErrors {
    it.secp256k1_public_key_uncompressed(privateKey.toJsUint8Array()).toKotlinByteArray()
  }

@Throws(KryptoCoreException::class)
public actual fun secp256k1Sign(privateKey: ByteArray, message: ByteArray): ByteArray =
  withCoreErrors {
    it.secp256k1_sign(privateKey.toJsUint8Array(), message.toJsUint8Array()).toKotlinByteArray()
  }

@Throws(KryptoCoreException::class)
public actual fun secp256k1Verify(
  publicKey: ByteArray,
  message: ByteArray,
  signature: ByteArray,
): Boolean = withCoreErrors {
  it.secp256k1_verify(
    publicKey.toJsUint8Array(),
    message.toJsUint8Array(),
    signature.toJsUint8Array(),
  )
}

@Throws(KryptoCoreException::class)
public actual fun secp256k1SignSha3256(privateKey: ByteArray, message: ByteArray): ByteArray =
  withCoreErrors {
    it
      .secp256k1_sign_sha3_256(privateKey.toJsUint8Array(), message.toJsUint8Array())
      .toKotlinByteArray()
  }

@Throws(KryptoCoreException::class)
public actual fun secp256k1VerifySha3256(
  publicKey: ByteArray,
  message: ByteArray,
  signature: ByteArray,
): Boolean = withCoreErrors {
  it.secp256k1_verify_sha3_256(
    publicKey.toJsUint8Array(),
    message.toJsUint8Array(),
    signature.toJsUint8Array(),
  )
}

@Throws(KryptoCoreException::class)
public actual fun secp256k1SignRecoverable(privateKey: ByteArray, message: ByteArray): ByteArray =
  withCoreErrors {
    it
      .secp256k1_sign_recoverable(privateKey.toJsUint8Array(), message.toJsUint8Array())
      .toKotlinByteArray()
  }

@Throws(KryptoCoreException::class)
public actual fun secp256k1RecoverPublicKey(message: ByteArray, signature: ByteArray): ByteArray =
  withCoreErrors {
    it
      .secp256k1_recover_public_key(message.toJsUint8Array(), signature.toJsUint8Array())
      .toKotlinByteArray()
  }

@Throws(KryptoCoreException::class)
public actual fun secp256k1SignRecoverableKeccak256(
  privateKey: ByteArray,
  message: ByteArray,
): ByteArray = withCoreErrors {
  it
    .secp256k1_sign_recoverable_keccak256(privateKey.toJsUint8Array(), message.toJsUint8Array())
    .toKotlinByteArray()
}

@Throws(KryptoCoreException::class)
public actual fun secp256k1RecoverPublicKeyKeccak256(
  message: ByteArray,
  signature: ByteArray,
): ByteArray = withCoreErrors {
  it
    .secp256k1_recover_public_key_keccak256(message.toJsUint8Array(), signature.toJsUint8Array())
    .toKotlinByteArray()
}

// --- Secp256r1 ---

public actual fun secp256r1GenerateKeypair(): KeyPairBytes = withCoreErrors {
  it.secp256r1_generate_keypair().decodeKeyPair()
}

@Throws(KryptoCoreException::class)
public actual fun secp256r1NormalizePublicKey(
  publicKey: ByteArray,
  compressed: Boolean,
): ByteArray = withCoreErrors {
  it.secp256r1_normalize_public_key(publicKey.toJsUint8Array(), compressed).toKotlinByteArray()
}

@Throws(KryptoCoreException::class)
public actual fun secp256r1PublicKeyFromPrivate(privateKey: ByteArray): ByteArray = withCoreErrors {
  it.secp256r1_public_key_from_private(privateKey.toJsUint8Array()).toKotlinByteArray()
}

@Throws(KryptoCoreException::class)
public actual fun secp256r1Sign(privateKey: ByteArray, message: ByteArray): ByteArray =
  withCoreErrors {
    it.secp256r1_sign(privateKey.toJsUint8Array(), message.toJsUint8Array()).toKotlinByteArray()
  }

@Throws(KryptoCoreException::class)
public actual fun secp256r1Verify(
  publicKey: ByteArray,
  message: ByteArray,
  signature: ByteArray,
): Boolean = withCoreErrors {
  it.secp256r1_verify(
    publicKey.toJsUint8Array(),
    message.toJsUint8Array(),
    signature.toJsUint8Array(),
  )
}

@Throws(KryptoCoreException::class)
public actual fun secp256r1SignSha3256(privateKey: ByteArray, message: ByteArray): ByteArray =
  withCoreErrors {
    it
      .secp256r1_sign_sha3_256(privateKey.toJsUint8Array(), message.toJsUint8Array())
      .toKotlinByteArray()
  }

@Throws(KryptoCoreException::class)
public actual fun secp256r1VerifySha3256(
  publicKey: ByteArray,
  message: ByteArray,
  signature: ByteArray,
): Boolean = withCoreErrors {
  it.secp256r1_verify_sha3_256(
    publicKey.toJsUint8Array(),
    message.toJsUint8Array(),
    signature.toJsUint8Array(),
  )
}

@Throws(KryptoCoreException::class)
public actual fun secp256r1SignRecoverable(privateKey: ByteArray, message: ByteArray): ByteArray =
  withCoreErrors {
    it
      .secp256r1_sign_recoverable(privateKey.toJsUint8Array(), message.toJsUint8Array())
      .toKotlinByteArray()
  }

@Throws(KryptoCoreException::class)
public actual fun secp256r1RecoverPublicKey(message: ByteArray, signature: ByteArray): ByteArray =
  withCoreErrors {
    it
      .secp256r1_recover_public_key(message.toJsUint8Array(), signature.toJsUint8Array())
      .toKotlinByteArray()
  }

// --- Hashes & KDF ---

public actual fun sha256(message: ByteArray): ByteArray = withCoreErrors {
  it.sha256(message.toJsUint8Array()).toKotlinByteArray()
}

public actual fun sha512(message: ByteArray): ByteArray = withCoreErrors {
  it.sha512(message.toJsUint8Array()).toKotlinByteArray()
}

public actual fun sha3256(message: ByteArray): ByteArray = withCoreErrors {
  it.sha3_256(message.toJsUint8Array()).toKotlinByteArray()
}

public actual fun sha3512(message: ByteArray): ByteArray = withCoreErrors {
  it.sha3_512(message.toJsUint8Array()).toKotlinByteArray()
}

public actual fun keccak256(message: ByteArray): ByteArray = withCoreErrors {
  it.keccak256(message.toJsUint8Array()).toKotlinByteArray()
}

public actual fun blake2b256(message: ByteArray): ByteArray = withCoreErrors {
  it.blake2b256(message.toJsUint8Array()).toKotlinByteArray()
}

@Throws(KryptoCoreException::class)
public actual fun hmacSha3256Digest(key: ByteArray, message: ByteArray): ByteArray =
  withCoreErrors {
    it.hmac_sha3_256_digest(key.toJsUint8Array(), message.toJsUint8Array()).toKotlinByteArray()
  }

@Throws(KryptoCoreException::class)
public actual fun hkdfSha3256Expand(
  ikm: ByteArray,
  salt: ByteArray,
  info: ByteArray,
  outputLength: UInt,
): ByteArray = withCoreErrors {
  it
    .hkdf_sha3_256_expand(
      ikm.toJsUint8Array(),
      salt.toJsUint8Array(),
      info.toJsUint8Array(),
      outputLength.toInt(),
    )
    .toKotlinByteArray()
}

// --- Symmetric AEAD (AES-256-GCM) ---

@Throws(KryptoCoreException::class)
public actual fun aes256GcmEncrypt(
  key: ByteArray,
  nonce: ByteArray,
  plaintext: ByteArray,
  aad: ByteArray,
): ByteArray = withCoreErrors {
  it
    .aes_256_gcm_encrypt(
      key.toJsUint8Array(),
      nonce.toJsUint8Array(),
      plaintext.toJsUint8Array(),
      aad.toJsUint8Array(),
    )
    .toKotlinByteArray()
}

@Throws(KryptoCoreException::class)
public actual fun aes256GcmDecrypt(
  key: ByteArray,
  nonce: ByteArray,
  ciphertext: ByteArray,
  aad: ByteArray,
): ByteArray = withCoreErrors {
  it
    .aes_256_gcm_decrypt(
      key.toJsUint8Array(),
      nonce.toJsUint8Array(),
      ciphertext.toJsUint8Array(),
      aad.toJsUint8Array(),
    )
    .toKotlinByteArray()
}

// --- Random ---

@Throws(KryptoCoreException::class)
public actual fun secureRandomBytes(length: UInt): ByteArray = withCoreErrors {
  it.secure_random_bytes(length.toInt()).toKotlinByteArray()
}

// --- BIP-39 / SLIP-0010 / BIP-32 ---

@Throws(KryptoCoreException::class)
public actual fun mnemonicGenerate(wordCount: UInt): String = withCoreErrors {
  it.mnemonic_generate(wordCount.toInt())
}

public actual fun mnemonicValidate(phrase: String): Boolean = withCoreErrors {
  it.mnemonic_validate(phrase)
}

@Throws(KryptoCoreException::class)
public actual fun mnemonicToSeed(phrase: String, passphrase: String): ByteArray = withCoreErrors {
  it.mnemonic_to_seed(phrase, passphrase).toKotlinByteArray()
}

@Throws(KryptoCoreException::class)
public actual fun mnemonicDerivePrivateKey(
  phrase: String,
  passphrase: String,
  scheme: SignatureScheme,
  path: String,
): ByteArray = withCoreErrors {
  it.mnemonic_derive_private_key(phrase, passphrase, scheme.toOrdinal(), path).toKotlinByteArray()
}

@Throws(KryptoCoreException::class)
public actual fun mnemonicDerivePublicKey(
  phrase: String,
  passphrase: String,
  scheme: SignatureScheme,
  path: String,
): ByteArray = withCoreErrors {
  it.mnemonic_derive_public_key(phrase, passphrase, scheme.toOrdinal(), path).toKotlinByteArray()
}

@Throws(KryptoCoreException::class)
public actual fun mnemonicDeriveKeypair(
  phrase: String,
  passphrase: String,
  scheme: SignatureScheme,
  path: String,
): KeyPairBytes = withCoreErrors {
  it.mnemonic_derive_keypair(phrase, passphrase, scheme.toOrdinal(), path).decodeKeyPair()
}
