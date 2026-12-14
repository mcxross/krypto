@file:Suppress("OPT_IN_USAGE")

package xyz.mcxross.krypto.zkp

import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.JsAny

@OptIn(ExperimentalWasmJsInterop::class)
internal external interface WasmBn254Groth16Verifier : JsAny {
  fun free()
  fun verify(publicInputs: JsUint8Array, proof: JsUint8Array): Boolean
}

@OptIn(ExperimentalWasmJsInterop::class)
internal external interface KryptoZkpWasmExports : JsAny {
  fun bn254_groth16_verifier_from_verifying_key(verifyingKey: JsUint8Array): WasmBn254Groth16Verifier
  fun bn254_groth16_verifier_from_components(encodedComponents: JsUint8Array): WasmBn254Groth16Verifier
  fun bn254_groth16_verifier_from_prepared_bytes(encodedPreparedKey: JsUint8Array): WasmBn254Groth16Verifier
  fun bn254_poseidon_hash(encodedInputs: JsUint8Array): JsUint8Array
  fun bn254_poseidon_hash_batch(encodedBatches: JsUint8Array): JsUint8Array
  fun bn254_prepare_groth16_verifying_key(verifyingKey: JsUint8Array): JsUint8Array
  fun bn254_prepare_groth16_verifying_key_components(encodedComponents: JsUint8Array): JsUint8Array
  fun bn254_verify_groth16(
    encodedPreparedKey: JsUint8Array,
    publicInputs: JsUint8Array,
    proof: JsUint8Array,
  ): Boolean
}

private inline fun <T> withZkpErrors(block: (KryptoZkpWasmExports) -> T): T {
  try {
    return block(kryptoWasmExports)
  } catch (error: Throwable) {
    throw decodeZkpException(extractJsErrorMessage(error))
  }
}

private fun decodeZkpException(rawMessage: String): KryptoZkpException {
  if (!rawMessage.startsWith("KRYPTO_ERR|")) {
    return KryptoZkpException.General(rawMessage)
  }
  val parts = rawMessage.split('|', limit = 3)
  return when (parts.getOrNull(1)) {
    "INVALID_INPUT" -> KryptoZkpException.InvalidInput()
    "INVALID_SIGNATURE" -> KryptoZkpException.InvalidSignature()
    "INPUT_TOO_SHORT" ->
      KryptoZkpException.InputTooShort(parts.getOrNull(2)?.toULongOrNull() ?: 0uL)
    "INPUT_TOO_LONG" ->
      KryptoZkpException.InputTooLong(parts.getOrNull(2)?.toULongOrNull() ?: 0uL)
    "INPUT_LENGTH_WRONG" ->
      KryptoZkpException.InputLengthWrong(parts.getOrNull(2)?.toULongOrNull() ?: 0uL)
    "GENERAL" -> KryptoZkpException.General(parts.getOrNull(2) ?: "")
    else -> KryptoZkpException.General(rawMessage)
  }
}

private fun encodeComponents(
  alphaG1: ByteArray,
  betaG2: ByteArray,
  gammaG2: ByteArray,
  deltaG2: ByteArray,
  gammaAbcG1: List<ByteArray>,
): JsUint8Array {
  val writer = WasmByteWriter()
  writer.writeBytes(alphaG1)
  writer.writeBytes(betaG2)
  writer.writeBytes(gammaG2)
  writer.writeBytes(deltaG2)
  writer.writeVecBytes(gammaAbcG1)
  return writer.toJsUint8Array()
}

private fun Bn254PreparedVerifyingKeyBytes.encode(): JsUint8Array {
  val writer = WasmByteWriter()
  writer.writeBytes(gammaAbcG1)
  writer.writeBytes(alphaG1BetaG2)
  writer.writeBytes(gammaG2NegPc)
  writer.writeBytes(deltaG2NegPc)
  return writer.toJsUint8Array()
}

private fun JsUint8Array.decodePreparedVk(): Bn254PreparedVerifyingKeyBytes {
  val reader = WasmByteReader(toKotlinByteArray())
  return Bn254PreparedVerifyingKeyBytes(
    gammaAbcG1 = reader.readBytes(),
    alphaG1BetaG2 = reader.readBytes(),
    gammaG2NegPc = reader.readBytes(),
    deltaG2NegPc = reader.readBytes(),
  )
}

public actual open class Bn254Groth16Verifier : Disposable, Bn254Groth16VerifierInterface {
  private var handle: WasmBn254Groth16Verifier?

  private constructor(handle: WasmBn254Groth16Verifier) {
    this.handle = handle
  }

  @Suppress("ConvertSecondaryConstructorToPrimary")
  public actual constructor(noPointer: NoPointer) {
    this.handle = null
  }

  private fun requireHandle(): WasmBn254Groth16Verifier =
    handle ?: throw IllegalStateException("${this::class.simpleName} object has already been destroyed")

  actual override fun destroy() {
    handle?.free()
    handle = null
  }

  actual override fun close() {
    destroy()
  }

  @Throws(KryptoZkpException::class)
  public actual override fun verify(publicInputs: ByteArray, proof: ByteArray): Boolean =
    withZkpErrors { requireHandle().verify(publicInputs.toJsUint8Array(), proof.toJsUint8Array()) }

  public actual companion object {
    @Throws(KryptoZkpException::class)
    public actual fun fromComponents(
      alphaG1: ByteArray,
      betaG2: ByteArray,
      gammaG2: ByteArray,
      deltaG2: ByteArray,
      gammaAbcG1: List<ByteArray>,
    ): Bn254Groth16Verifier =
      withZkpErrors { exports ->
        Bn254Groth16Verifier(
          exports.bn254_groth16_verifier_from_components(
            encodeComponents(alphaG1, betaG2, gammaG2, deltaG2, gammaAbcG1)
          )
        )
      }

    @Throws(KryptoZkpException::class)
    public actual fun fromPreparedBytes(
      preparedKey: Bn254PreparedVerifyingKeyBytes,
    ): Bn254Groth16Verifier =
      withZkpErrors { exports ->
        Bn254Groth16Verifier(
          exports.bn254_groth16_verifier_from_prepared_bytes(preparedKey.encode())
        )
      }

    @Throws(KryptoZkpException::class)
    public actual fun fromVerifyingKey(verifyingKey: ByteArray): Bn254Groth16Verifier =
      withZkpErrors { exports ->
        Bn254Groth16Verifier(
          exports.bn254_groth16_verifier_from_verifying_key(verifyingKey.toJsUint8Array())
        )
      }
  }
}

@Throws(KryptoZkpException::class)
public actual fun bn254PoseidonHash(inputs: List<ByteArray>): ByteArray =
  withZkpErrors { exports ->
    val writer = WasmByteWriter()
    writer.writeVecBytes(inputs)
    exports.bn254_poseidon_hash(writer.toJsUint8Array()).toKotlinByteArray()
  }

@Throws(KryptoZkpException::class)
public actual fun bn254PoseidonHashBatch(batches: List<List<ByteArray>>): List<ByteArray> =
  withZkpErrors { exports ->
    val writer = WasmByteWriter()
    writer.writeVecVecBytes(batches)
    val encoded = exports.bn254_poseidon_hash_batch(writer.toJsUint8Array()).toKotlinByteArray()
    WasmByteReader(encoded).readVecBytes()
  }

@Throws(KryptoZkpException::class)
public actual fun bn254PrepareGroth16VerifyingKey(
  verifyingKey: ByteArray,
): Bn254PreparedVerifyingKeyBytes =
  withZkpErrors {
    it.bn254_prepare_groth16_verifying_key(verifyingKey.toJsUint8Array()).decodePreparedVk()
  }

@Throws(KryptoZkpException::class)
public actual fun bn254PrepareGroth16VerifyingKeyComponents(
  alphaG1: ByteArray,
  betaG2: ByteArray,
  gammaG2: ByteArray,
  deltaG2: ByteArray,
  gammaAbcG1: List<ByteArray>,
): Bn254PreparedVerifyingKeyBytes =
  withZkpErrors {
    it.bn254_prepare_groth16_verifying_key_components(
      encodeComponents(alphaG1, betaG2, gammaG2, deltaG2, gammaAbcG1)
    ).decodePreparedVk()
  }

@Throws(KryptoZkpException::class)
public actual fun bn254VerifyGroth16(
  preparedKey: Bn254PreparedVerifyingKeyBytes,
  publicInputs: ByteArray,
  proof: ByteArray,
): Boolean =
  withZkpErrors {
    it.bn254_verify_groth16(
      preparedKey.encode(),
      publicInputs.toJsUint8Array(),
      proof.toJsUint8Array(),
    )
  }
