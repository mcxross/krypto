@file:Suppress("OPT_IN_USAGE")

package xyz.mcxross.krypto.ibe

import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.JsAny

@OptIn(ExperimentalWasmJsInterop::class)
internal external interface WasmIbeScheme : JsAny {
  fun free()
  fun config(): JsUint8Array
  fun derive_key(encodedArgs: JsUint8Array): JsUint8Array
  fun verify_pop(publicKey: JsUint8Array, message: JsUint8Array, signature: JsUint8Array): Boolean
  fun encrypt(encodedArgs: JsUint8Array): JsUint8Array
  fun decrypt(
    nonce: JsUint8Array,
    sk: JsUint8Array,
    ciphertext: JsUint8Array,
    id: JsUint8Array,
    objectId: String,
    index: Int,
  ): JsUint8Array
  fun verify_user_secret_key(sk: JsUint8Array, id: JsUint8Array, pk: JsUint8Array): Boolean
  fun extract_user_secret_key(masterSkBytes: JsUint8Array, id: JsUint8Array): JsUint8Array
}

@OptIn(ExperimentalWasmJsInterop::class)
internal external interface KryptoIbeWasmExports : JsAny {
  fun ibe_scheme_from_preset(presetOrdinal: Int): WasmIbeScheme
  fun ibe_scheme_from_config(encodedConfig: JsUint8Array): WasmIbeScheme
  fun ibe_preset_config(presetOrdinal: Int): JsUint8Array
  fun bls12381_derive_public_key_g1(scalarBytes: JsUint8Array): JsUint8Array
  fun bls12381_derive_public_key_g2(scalarBytes: JsUint8Array): JsUint8Array
  fun bls12381_elgamal_decrypt(secretKey: JsUint8Array, c0: JsUint8Array, c1: JsUint8Array): JsUint8Array
}

private inline fun <T> withIbeErrors(block: (KryptoIbeWasmExports) -> T): T {
  try {
    return block(kryptoWasmExports)
  } catch (error: Throwable) {
    throw decodeIbeException(extractJsErrorMessage(error))
  }
}

private fun decodeIbeException(rawMessage: String): KryptoIbeException {
  if (!rawMessage.startsWith("KRYPTO_ERR|")) {
    return KryptoIbeException.General(rawMessage)
  }
  val parts = rawMessage.split('|', limit = 3)
  return when (parts.getOrNull(1)) {
    "INVALID_INPUT" -> KryptoIbeException.InvalidInput()
    "INVALID_SIGNATURE" -> KryptoIbeException.InvalidSignature()
    "INPUT_TOO_SHORT" ->
      KryptoIbeException.InputTooShort(parts.getOrNull(2)?.toULongOrNull() ?: 0uL)
    "INPUT_TOO_LONG" ->
      KryptoIbeException.InputTooLong(parts.getOrNull(2)?.toULongOrNull() ?: 0uL)
    "INPUT_LENGTH_WRONG" ->
      KryptoIbeException.InputLengthWrong(parts.getOrNull(2)?.toULongOrNull() ?: 0uL)
    "GENERAL" -> KryptoIbeException.General(parts.getOrNull(2) ?: "")
    else -> KryptoIbeException.General(rawMessage)
  }
}

private fun IbePreset.toOrdinal(): Int =
  when (this) {
    IbePreset.SUI_SEAL -> 0
  }

private fun IbeConfig.encode(): JsUint8Array {
  val writer = WasmByteWriter()
  writer.writeBytes(blsSigDst)
  writer.writeBytes(idDst)
  writer.writeBytes(popDst)
  writer.writeBytes(kdfDst)
  writer.writeBytes(deriveKeyDst)
  writer.writeOptU32(objectIdLen)
  return writer.toJsUint8Array()
}

private fun JsUint8Array.decodeIbeConfig(): IbeConfig {
  val reader = WasmByteReader(toKotlinByteArray())
  return IbeConfig(
    blsSigDst = reader.readBytes(),
    idDst = reader.readBytes(),
    popDst = reader.readBytes(),
    kdfDst = reader.readBytes(),
    deriveKeyDst = reader.readBytes(),
    objectIdLen = reader.readOptU32(),
  )
}

public actual open class IbeScheme : Disposable, IbeSchemeInterface {
  private var handle: WasmIbeScheme?

  private constructor(handle: WasmIbeScheme) {
    this.handle = handle
  }

  @Suppress("ConvertSecondaryConstructorToPrimary")
  public actual constructor(noPointer: NoPointer) {
    this.handle = null
  }

  private fun requireHandle(): WasmIbeScheme =
    handle ?: throw IllegalStateException("${this::class.simpleName} object has already been destroyed")

  actual override fun destroy() {
    handle?.free()
    handle = null
  }

  actual override fun close() {
    destroy()
  }

  public actual override fun config(): IbeConfig =
    withIbeErrors { requireHandle().config().decodeIbeConfig() }

  @Throws(KryptoIbeException::class)
  public actual override fun decrypt(
    nonce: ByteArray,
    sk: ByteArray,
    ciphertext: ByteArray,
    id: ByteArray,
    objectId: String,
    index: UInt,
  ): ByteArray =
    withIbeErrors {
      requireHandle()
        .decrypt(
          nonce.toJsUint8Array(),
          sk.toJsUint8Array(),
          ciphertext.toJsUint8Array(),
          id.toJsUint8Array(),
          objectId,
          index.toInt(),
        )
        .toKotlinByteArray()
    }

  @Throws(KryptoIbeException::class)
  public actual override fun deriveKey(
    purpose: UByte,
    baseKey: ByteArray,
    encryptedShares: List<ByteArray>,
    threshold: UInt,
    keyServers: List<String>,
  ): ByteArray =
    withIbeErrors {
      val writer = WasmByteWriter()
      writer.writeU8(purpose.toInt())
      writer.writeBytes(baseKey)
      writer.writeVecBytes(encryptedShares)
      writer.writeU32(threshold)
      writer.writeVecString(keyServers)
      requireHandle().derive_key(writer.toJsUint8Array()).toKotlinByteArray()
    }

  @Throws(KryptoIbeException::class)
  public actual override fun encrypt(
    publicKeys: List<ByteArray>,
    id: ByteArray,
    shares: List<ByteArray>,
    indices: List<UInt>,
    baseKey: ByteArray,
    threshold: UInt,
    objectIds: List<String>,
  ): IbeEncryptionResult =
    withIbeErrors {
      val writer = WasmByteWriter()
      writer.writeVecBytes(publicKeys)
      writer.writeBytes(id)
      writer.writeVecBytes(shares)
      writer.writeVecU32(indices)
      writer.writeBytes(baseKey)
      writer.writeU32(threshold)
      writer.writeVecString(objectIds)
      val out = requireHandle().encrypt(writer.toJsUint8Array()).toKotlinByteArray()
      val reader = WasmByteReader(out)
      IbeEncryptionResult(
        nonce = reader.readBytes(),
        encryptedShares = reader.readVecBytes(),
        encryptedRandomness = reader.readBytes(),
      )
    }

  @Throws(KryptoIbeException::class)
  public actual override fun extractUserSecretKey(
    masterSkBytes: ByteArray,
    id: ByteArray,
  ): ByteArray =
    withIbeErrors {
      requireHandle()
        .extract_user_secret_key(masterSkBytes.toJsUint8Array(), id.toJsUint8Array())
        .toKotlinByteArray()
    }

  @Throws(KryptoIbeException::class)
  public actual override fun verifyPop(
    publicKey: ByteArray,
    message: ByteArray,
    signature: ByteArray,
  ): Boolean =
    withIbeErrors {
      requireHandle()
        .verify_pop(publicKey.toJsUint8Array(), message.toJsUint8Array(), signature.toJsUint8Array())
    }

  @Throws(KryptoIbeException::class)
  public actual override fun verifyUserSecretKey(
    sk: ByteArray,
    id: ByteArray,
    pk: ByteArray,
  ): Boolean =
    withIbeErrors {
      requireHandle()
        .verify_user_secret_key(sk.toJsUint8Array(), id.toJsUint8Array(), pk.toJsUint8Array())
    }

  public actual companion object {
    @Throws(KryptoIbeException::class)
    public actual fun fromConfig(config: IbeConfig): IbeScheme =
      withIbeErrors { exports -> IbeScheme(exports.ibe_scheme_from_config(config.encode())) }

    public actual fun fromPreset(preset: IbePreset): IbeScheme =
      withIbeErrors { exports -> IbeScheme(exports.ibe_scheme_from_preset(preset.toOrdinal())) }
  }
}

@Throws(KryptoIbeException::class)
public actual fun bls12381DerivePublicKeyG1(scalarBytes: ByteArray): ByteArray =
  withIbeErrors { it.bls12381_derive_public_key_g1(scalarBytes.toJsUint8Array()).toKotlinByteArray() }

@Throws(KryptoIbeException::class)
public actual fun bls12381DerivePublicKeyG2(scalarBytes: ByteArray): ByteArray =
  withIbeErrors { it.bls12381_derive_public_key_g2(scalarBytes.toJsUint8Array()).toKotlinByteArray() }

@Throws(KryptoIbeException::class)
public actual fun bls12381ElgamalDecrypt(
  secretKey: ByteArray,
  c0: ByteArray,
  c1: ByteArray,
): ByteArray =
  withIbeErrors {
    it.bls12381_elgamal_decrypt(secretKey.toJsUint8Array(), c0.toJsUint8Array(), c1.toJsUint8Array())
      .toKotlinByteArray()
  }

public actual fun ibePresetConfig(preset: IbePreset): IbeConfig =
  withIbeErrors { it.ibe_preset_config(preset.toOrdinal()).decodeIbeConfig() }
