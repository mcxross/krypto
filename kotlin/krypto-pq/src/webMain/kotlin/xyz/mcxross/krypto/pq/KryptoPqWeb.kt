@file:Suppress("OPT_IN_USAGE")

package xyz.mcxross.krypto.pq

import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.JsAny

@OptIn(ExperimentalWasmJsInterop::class)
internal external interface WasmMlDsa65Signer : JsAny {
  fun free()
  fun public_key(): JsUint8Array
  fun seed(): JsUint8Array
  fun sign(message: JsUint8Array): JsUint8Array
}

@OptIn(ExperimentalWasmJsInterop::class)
internal external interface KryptoPqWasmExports : JsAny {
  fun mldsa65_signer_from_seed(seed: JsUint8Array): WasmMlDsa65Signer
  fun mldsa65_signer_from_mnemonic(phrase: String, passphrase: String, path: String?): WasmMlDsa65Signer
  fun mldsa65_generate_keypair(): JsUint8Array
  fun mldsa65_public_key_from_seed(seed: JsUint8Array): JsUint8Array
  fun mldsa65_sign(seed: JsUint8Array, message: JsUint8Array): JsUint8Array
  fun mldsa65_verify(publicKey: JsUint8Array, message: JsUint8Array, signature: JsUint8Array): Boolean
  fun mldsa65_verify_batch(encodedBatch: JsUint8Array): Boolean
  fun mldsa65_derive_keypair_from_seed(seed: JsUint8Array, path: String?): JsUint8Array
  fun mldsa65_derive_keypair(phrase: String, passphrase: String, path: String?): JsUint8Array
  fun mldsa65_sui_address_bytes(publicKey: JsUint8Array): JsUint8Array
}

private inline fun <T> withPqErrors(block: (KryptoPqWasmExports) -> T): T {
  try {
    return block(kryptoWasmExports)
  } catch (error: Throwable) {
    throw decodePqException(extractJsErrorMessage(error))
  }
}

private fun decodePqException(rawMessage: String): KryptoPqException {
  if (!rawMessage.startsWith("KRYPTO_ERR|")) {
    return KryptoPqException.General(rawMessage)
  }
  val parts = rawMessage.split('|', limit = 3)
  return when (parts.getOrNull(1)) {
    "INVALID_INPUT" -> KryptoPqException.InvalidInput()
    "INVALID_SIGNATURE" -> KryptoPqException.InvalidSignature()
    "INPUT_TOO_SHORT" ->
      KryptoPqException.InputTooShort(parts.getOrNull(2)?.toULongOrNull() ?: 0uL)
    "INPUT_TOO_LONG" ->
      KryptoPqException.InputTooLong(parts.getOrNull(2)?.toULongOrNull() ?: 0uL)
    "INPUT_LENGTH_WRONG" ->
      KryptoPqException.InputLengthWrong(parts.getOrNull(2)?.toULongOrNull() ?: 0uL)
    "GENERAL" -> KryptoPqException.General(parts.getOrNull(2) ?: "")
    else -> KryptoPqException.General(rawMessage)
  }
}

private fun JsUint8Array.decodeKeyPair(): MlDsa65KeyPairBytes {
  val reader = WasmByteReader(toKotlinByteArray())
  return MlDsa65KeyPairBytes(
    publicKey = reader.readBytes(),
    privateKey = reader.readBytes(),
  )
}

public actual open class MlDsa65Signer : Disposable, MlDsa65SignerInterface {
  private var handle: WasmMlDsa65Signer?

  private constructor(handle: WasmMlDsa65Signer) {
    this.handle = handle
  }

  @Suppress("ConvertSecondaryConstructorToPrimary")
  public actual constructor(noPointer: NoPointer) {
    this.handle = null
  }

  private fun requireHandle(): WasmMlDsa65Signer =
    handle ?: throw IllegalStateException("${this::class.simpleName} object has already been destroyed")

  actual override fun destroy() {
    handle?.free()
    handle = null
  }

  actual override fun close() {
    destroy()
  }

  public actual override fun publicKey(): ByteArray =
    withPqErrors { requireHandle().public_key().toKotlinByteArray() }

  public actual override fun seed(): ByteArray =
    withPqErrors { requireHandle().seed().toKotlinByteArray() }

  @Throws(KryptoPqException::class)
  public actual override fun sign(message: ByteArray): ByteArray =
    withPqErrors { requireHandle().sign(message.toJsUint8Array()).toKotlinByteArray() }

  public actual companion object {
    @Throws(KryptoPqException::class)
    public actual fun fromMnemonic(
      phrase: String,
      passphrase: String,
      path: String?,
    ): MlDsa65Signer =
      withPqErrors { exports ->
        MlDsa65Signer(exports.mldsa65_signer_from_mnemonic(phrase, passphrase, path))
      }

    @Throws(KryptoPqException::class)
    public actual fun fromSeed(seed: ByteArray): MlDsa65Signer =
      withPqErrors { exports ->
        MlDsa65Signer(exports.mldsa65_signer_from_seed(seed.toJsUint8Array()))
      }
  }
}

@Throws(KryptoPqException::class)
public actual fun mldsa65DeriveKeypair(
  phrase: String,
  passphrase: String,
  path: String?,
): MlDsa65KeyPairBytes =
  withPqErrors { it.mldsa65_derive_keypair(phrase, passphrase, path).decodeKeyPair() }

@Throws(KryptoPqException::class)
public actual fun mldsa65DeriveKeypairFromSeed(
  seed: ByteArray,
  path: String?,
): MlDsa65KeyPairBytes =
  withPqErrors {
    it.mldsa65_derive_keypair_from_seed(seed.toJsUint8Array(), path).decodeKeyPair()
  }

public actual fun mldsa65GenerateKeypair(): MlDsa65KeyPairBytes =
  withPqErrors { it.mldsa65_generate_keypair().decodeKeyPair() }

@Throws(KryptoPqException::class)
public actual fun mldsa65PublicKeyFromSeed(seed: ByteArray): ByteArray =
  withPqErrors { it.mldsa65_public_key_from_seed(seed.toJsUint8Array()).toKotlinByteArray() }

@Throws(KryptoPqException::class)
public actual fun mldsa65Sign(seed: ByteArray, message: ByteArray): ByteArray =
  withPqErrors {
    it.mldsa65_sign(seed.toJsUint8Array(), message.toJsUint8Array()).toKotlinByteArray()
  }

@Throws(KryptoPqException::class)
public actual fun mldsa65Verify(
  publicKey: ByteArray,
  message: ByteArray,
  signature: ByteArray,
): Boolean =
  withPqErrors {
    it.mldsa65_verify(
      publicKey.toJsUint8Array(),
      message.toJsUint8Array(),
      signature.toJsUint8Array(),
    )
  }

@Throws(KryptoPqException::class)
public actual fun mldsa65VerifyBatch(
  publicKeys: List<ByteArray>,
  messages: List<ByteArray>,
  signatures: List<ByteArray>,
): Boolean =
  withPqErrors { exports ->
    val writer = WasmByteWriter()
    writer.writeVecBytes(publicKeys)
    writer.writeVecBytes(messages)
    writer.writeVecBytes(signatures)
    exports.mldsa65_verify_batch(writer.toJsUint8Array())
  }

@Throws(KryptoPqException::class)
public actual fun mldsa65SuiAddressBytes(publicKey: ByteArray): ByteArray =
  withPqErrors { it.mldsa65_sui_address_bytes(publicKey.toJsUint8Array()).toKotlinByteArray() }
