@file:Suppress("OPT_IN_USAGE")

package xyz.mcxross.krypto.confidential

import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.JsAny

@OptIn(ExperimentalWasmJsInterop::class)
internal external interface WasmBatchEncryptor : JsAny {
  fun free()
  fun config(): JsUint8Array
  fun encrypt(
    encryptionKeyBcs: JsUint8Array,
    plaintextBcs: JsUint8Array,
    associatedDataBcs: JsUint8Array,
  ): JsUint8Array
}

@OptIn(ExperimentalWasmJsInterop::class)
internal external interface WasmConfidentialAssetScheme : JsAny {
  fun free()
  fun config(): JsUint8Array
  fun generate_keypair(): JsUint8Array
  fun public_key_from_private(privateKey: JsUint8Array): JsUint8Array
  fun encrypt(encodedArgs: JsUint8Array): JsUint8Array
  fun decrypt(
    privateKey: JsUint8Array,
    commitment: JsUint8Array,
    handle: JsUint8Array,
    bitWidth: Int,
  ): JsUint8Array
  fun range_prove(encodedArgs: JsUint8Array): JsUint8Array
  fun range_verify(encodedArgs: JsUint8Array): Boolean
  fun registration_prove(
    privateKey: JsUint8Array,
    senderAddress: JsUint8Array,
    tokenAddress: JsUint8Array,
    chainId: Int,
  ): JsUint8Array
  fun registration_verify(encodedArgs: JsUint8Array): Boolean
  fun key_rotation_prove(encodedArgs: JsUint8Array): JsUint8Array
  fun key_rotation_verify(encodedArgs: JsUint8Array): Boolean
  fun withdraw_prove(encodedInput: JsUint8Array): JsUint8Array
  fun withdraw_verify(encodedArgs: JsUint8Array): Boolean
  fun transfer_prove(encodedInput: JsUint8Array): JsUint8Array
  fun transfer_verify(encodedArgs: JsUint8Array): Boolean
}

@OptIn(ExperimentalWasmJsInterop::class)
internal external interface KryptoConfidentialWasmExports : JsAny {
  fun batch_encryptor_from_preset(presetOrdinal: Int): WasmBatchEncryptor
  fun batch_encryptor_from_config(encodedConfig: JsUint8Array): WasmBatchEncryptor
  fun batch_encryption_preset_config(presetOrdinal: Int): JsUint8Array
  fun confidential_asset_scheme_from_preset(presetOrdinal: Int): WasmConfidentialAssetScheme
  fun confidential_asset_scheme_from_config(encodedConfig: JsUint8Array): WasmConfidentialAssetScheme
  fun confidential_asset_preset_config(presetOrdinal: Int): JsUint8Array
  fun twisted_ed25519_private_key_from_signature(signature: JsUint8Array): JsUint8Array
  fun twisted_elgamal_encrypt_zero_randomness(encodedAmount: JsUint8Array): JsUint8Array
  fun twisted_elgamal_combine(
    leftCommitment: JsUint8Array,
    leftHandle: JsUint8Array,
    rightCommitment: JsUint8Array,
    rightHandle: JsUint8Array,
    subtract: Boolean,
  ): JsUint8Array
  fun ristretto_solve_bounded_discrete_log(compressedPoint: JsUint8Array, bitWidth: Int): JsUint8Array
}

private inline fun <T> withConfidentialErrors(block: (KryptoConfidentialWasmExports) -> T): T {
  try {
    return block(kryptoWasmExports)
  } catch (error: Throwable) {
    throw decodeConfidentialException(extractJsErrorMessage(error))
  }
}

private fun decodeConfidentialException(rawMessage: String): KryptoConfidentialException {
  if (!rawMessage.startsWith("KRYPTO_ERR|")) {
    return KryptoConfidentialException.General(rawMessage)
  }
  val parts = rawMessage.split('|', limit = 3)
  return when (parts.getOrNull(1)) {
    "INVALID_INPUT" -> KryptoConfidentialException.InvalidInput()
    "INVALID_SIGNATURE" -> KryptoConfidentialException.InvalidSignature()
    "INPUT_TOO_SHORT" ->
      KryptoConfidentialException.InputTooShort(parts.getOrNull(2)?.toULongOrNull() ?: 0uL)
    "INPUT_TOO_LONG" ->
      KryptoConfidentialException.InputTooLong(parts.getOrNull(2)?.toULongOrNull() ?: 0uL)
    "INPUT_LENGTH_WRONG" ->
      KryptoConfidentialException.InputLengthWrong(parts.getOrNull(2)?.toULongOrNull() ?: 0uL)
    "GENERAL" -> KryptoConfidentialException.General(parts.getOrNull(2) ?: "")
    else -> KryptoConfidentialException.General(rawMessage)
  }
}

private fun BatchEncryptionPreset.toOrdinal(): Int =
  when (this) {
    BatchEncryptionPreset.APTOS -> 0
  }

private fun ConfidentialAssetPreset.toOrdinal(): Int =
  when (this) {
    ConfidentialAssetPreset.APTOS -> 0
  }

private fun BatchEncryptionConfig.encode(): JsUint8Array {
  val writer = WasmByteWriter()
  writer.writeBytes(hkdfSalt)
  writer.writeBytes(idHashDst)
  writer.writeBytes(hashG2ElementDst)
  return writer.toJsUint8Array()
}

private fun JsUint8Array.decodeBatchConfig(): BatchEncryptionConfig {
  val reader = WasmByteReader(toKotlinByteArray())
  return BatchEncryptionConfig(
    hkdfSalt = reader.readBytes(),
    idHashDst = reader.readBytes(),
    hashG2ElementDst = reader.readBytes(),
  )
}

private fun ConfidentialAssetConfig.encode(): JsUint8Array {
  val writer = WasmByteWriter()
  writer.writeBytes(blindingBasePoint)
  writer.writeBytes(rangeProofDomain)
  writer.writeU8(rangeBitWidth.toInt())
  writer.writeBytes(frameworkAddress)
  writer.writeString(registrationProtocol)
  writer.writeString(registrationType)
  writer.writeString(keyRotationProtocol)
  writer.writeString(keyRotationType)
  writer.writeString(withdrawProtocol)
  writer.writeString(withdrawType)
  writer.writeString(transferProtocol)
  writer.writeString(transferType)
  return writer.toJsUint8Array()
}

private fun JsUint8Array.decodeAssetConfig(): ConfidentialAssetConfig {
  val reader = WasmByteReader(toKotlinByteArray())
  return ConfidentialAssetConfig(
    blindingBasePoint = reader.readBytes(),
    rangeProofDomain = reader.readBytes(),
    rangeBitWidth = reader.readU8(),
    frameworkAddress = reader.readBytes(),
    registrationProtocol = reader.readString(),
    registrationType = reader.readString(),
    keyRotationProtocol = reader.readString(),
    keyRotationType = reader.readString(),
    withdrawProtocol = reader.readString(),
    withdrawType = reader.readString(),
    transferProtocol = reader.readString(),
    transferType = reader.readString(),
  )
}

private fun JsUint8Array.decodeCiphertext(): TwistedElGamalCiphertextBytes {
  val reader = WasmByteReader(toKotlinByteArray())
  return TwistedElGamalCiphertextBytes(
    commitment = reader.readBytes(),
    handle = reader.readBytes(),
    randomness = reader.readBytes(),
  )
}

private fun WasmByteWriter.writeSigmaProof(proof: ConfidentialSigmaProofBytes) {
  writeVecBytes(proof.commitment)
  writeVecBytes(proof.response)
}

private fun WasmByteReader.readSigmaProof(): ConfidentialSigmaProofBytes =
  ConfidentialSigmaProofBytes(
    commitment = readVecBytes(),
    response = readVecBytes(),
  )

public actual open class BatchEncryptor : Disposable, BatchEncryptorInterface {
  private var handle: WasmBatchEncryptor?

  private constructor(handle: WasmBatchEncryptor) {
    this.handle = handle
  }

  @Suppress("ConvertSecondaryConstructorToPrimary")
  public actual constructor(noPointer: NoPointer) {
    this.handle = null
  }

  private fun requireHandle(): WasmBatchEncryptor =
    handle ?: throw IllegalStateException("${this::class.simpleName} object has already been destroyed")

  actual override fun destroy() {
    handle?.free()
    handle = null
  }

  actual override fun close() {
    destroy()
  }

  public actual override fun config(): BatchEncryptionConfig =
    withConfidentialErrors { requireHandle().config().decodeBatchConfig() }

  @Throws(KryptoConfidentialException::class)
  public actual override fun encrypt(
    encryptionKeyBcs: ByteArray,
    plaintextBcs: ByteArray,
    associatedDataBcs: ByteArray,
  ): ByteArray =
    withConfidentialErrors {
      requireHandle()
        .encrypt(
          encryptionKeyBcs.toJsUint8Array(),
          plaintextBcs.toJsUint8Array(),
          associatedDataBcs.toJsUint8Array(),
        )
        .toKotlinByteArray()
    }

  public actual companion object {
    @Throws(KryptoConfidentialException::class)
    public actual fun fromConfig(config: BatchEncryptionConfig): BatchEncryptor =
      withConfidentialErrors { exports ->
        BatchEncryptor(exports.batch_encryptor_from_config(config.encode()))
      }

    public actual fun fromPreset(preset: BatchEncryptionPreset): BatchEncryptor =
      withConfidentialErrors { exports ->
        BatchEncryptor(exports.batch_encryptor_from_preset(preset.toOrdinal()))
      }
  }
}

public actual open class ConfidentialAssetScheme : Disposable, ConfidentialAssetSchemeInterface {
  private var handle: WasmConfidentialAssetScheme?

  private constructor(handle: WasmConfidentialAssetScheme) {
    this.handle = handle
  }

  @Suppress("ConvertSecondaryConstructorToPrimary")
  public actual constructor(noPointer: NoPointer) {
    this.handle = null
  }

  private fun requireHandle(): WasmConfidentialAssetScheme =
    handle ?: throw IllegalStateException("${this::class.simpleName} object has already been destroyed")

  actual override fun destroy() {
    handle?.free()
    handle = null
  }

  actual override fun close() {
    destroy()
  }

  public actual override fun config(): ConfidentialAssetConfig =
    withConfidentialErrors { requireHandle().config().decodeAssetConfig() }

  public actual override fun generateKeypair(): TwistedEd25519KeyPairBytes =
    withConfidentialErrors {
      val reader = WasmByteReader(requireHandle().generate_keypair().toKotlinByteArray())
      TwistedEd25519KeyPairBytes(
        publicKey = reader.readBytes(),
        privateKey = reader.readBytes(),
      )
    }

  @Throws(KryptoConfidentialException::class)
  public actual override fun publicKeyFromPrivate(privateKey: ByteArray): ByteArray =
    withConfidentialErrors {
      requireHandle().public_key_from_private(privateKey.toJsUint8Array()).toKotlinByteArray()
    }

  @Throws(KryptoConfidentialException::class)
  public actual override fun encrypt(
    publicKey: ByteArray,
    amount: ULong,
    randomness: ByteArray?,
  ): TwistedElGamalCiphertextBytes =
    withConfidentialErrors {
      val writer = WasmByteWriter()
      writer.writeBytes(publicKey)
      writer.writeU64(amount)
      writer.writeOptBytes(randomness)
      requireHandle().encrypt(writer.toJsUint8Array()).decodeCiphertext()
    }

  @Throws(KryptoConfidentialException::class)
  public actual override fun decrypt(
    privateKey: ByteArray,
    commitment: ByteArray,
    handle: ByteArray,
    bitWidth: UByte,
  ): ULong =
    withConfidentialErrors {
      val leBytes =
        requireHandle()
          .decrypt(
            privateKey.toJsUint8Array(),
            commitment.toJsUint8Array(),
            handle.toJsUint8Array(),
            bitWidth.toInt(),
          )
          .toKotlinByteArray()
      WasmByteReader(leBytes).readU64()
    }

  @Throws(KryptoConfidentialException::class)
  public actual override fun rangeProve(
    values: List<ULong>,
    blindings: List<ByteArray>,
  ): ConfidentialRangeProofBytes =
    withConfidentialErrors {
      val writer = WasmByteWriter()
      writer.writeVecU64(values)
      writer.writeVecBytes(blindings)
      val reader = WasmByteReader(requireHandle().range_prove(writer.toJsUint8Array()).toKotlinByteArray())
      ConfidentialRangeProofBytes(
        proof = reader.readBytes(),
        commitments = reader.readVecBytes(),
      )
    }

  @Throws(KryptoConfidentialException::class)
  public actual override fun rangeVerify(
    proof: ByteArray,
    commitments: List<ByteArray>,
  ): Boolean =
    withConfidentialErrors {
      val writer = WasmByteWriter()
      writer.writeBytes(proof)
      writer.writeVecBytes(commitments)
      requireHandle().range_verify(writer.toJsUint8Array())
    }

  @Throws(KryptoConfidentialException::class)
  public actual override fun registrationProve(
    privateKey: ByteArray,
    senderAddress: ByteArray,
    tokenAddress: ByteArray,
    chainId: UByte,
  ): ConfidentialSigmaProofBytes =
    withConfidentialErrors {
      val out =
        requireHandle()
          .registration_prove(
            privateKey.toJsUint8Array(),
            senderAddress.toJsUint8Array(),
            tokenAddress.toJsUint8Array(),
            chainId.toInt(),
          )
          .toKotlinByteArray()
      WasmByteReader(out).readSigmaProof()
    }

  @Throws(KryptoConfidentialException::class)
  public actual override fun registrationVerify(
    publicKey: ByteArray,
    senderAddress: ByteArray,
    tokenAddress: ByteArray,
    chainId: UByte,
    proof: ConfidentialSigmaProofBytes,
  ): Boolean =
    withConfidentialErrors {
      val writer = WasmByteWriter()
      writer.writeBytes(publicKey)
      writer.writeBytes(senderAddress)
      writer.writeBytes(tokenAddress)
      writer.writeU8(chainId.toInt())
      writer.writeSigmaProof(proof)
      requireHandle().registration_verify(writer.toJsUint8Array())
    }

  @Throws(KryptoConfidentialException::class)
  public actual override fun keyRotationProve(
    currentPrivateKey: ByteArray,
    newPrivateKey: ByteArray,
    oldHandles: List<ByteArray>,
    senderAddress: ByteArray,
    tokenAddress: ByteArray,
    chainId: UByte,
  ): ConfidentialKeyRotationProofBytes =
    withConfidentialErrors {
      val writer = WasmByteWriter()
      writer.writeBytes(currentPrivateKey)
      writer.writeBytes(newPrivateKey)
      writer.writeVecBytes(oldHandles)
      writer.writeBytes(senderAddress)
      writer.writeBytes(tokenAddress)
      writer.writeU8(chainId.toInt())
      val reader = WasmByteReader(requireHandle().key_rotation_prove(writer.toJsUint8Array()).toKotlinByteArray())
      ConfidentialKeyRotationProofBytes(
        newPublicKey = reader.readBytes(),
        newHandles = reader.readVecBytes(),
        proof = reader.readSigmaProof(),
      )
    }

  @Throws(KryptoConfidentialException::class)
  public actual override fun keyRotationVerify(
    oldPublicKey: ByteArray,
    newPublicKey: ByteArray,
    oldHandles: List<ByteArray>,
    newHandles: List<ByteArray>,
    senderAddress: ByteArray,
    tokenAddress: ByteArray,
    chainId: UByte,
    proof: ConfidentialSigmaProofBytes,
  ): Boolean =
    withConfidentialErrors {
      val writer = WasmByteWriter()
      writer.writeBytes(oldPublicKey)
      writer.writeBytes(newPublicKey)
      writer.writeVecBytes(oldHandles)
      writer.writeVecBytes(newHandles)
      writer.writeBytes(senderAddress)
      writer.writeBytes(tokenAddress)
      writer.writeU8(chainId.toInt())
      writer.writeSigmaProof(proof)
      requireHandle().key_rotation_verify(writer.toJsUint8Array())
    }

  @Throws(KryptoConfidentialException::class)
  public actual override fun withdrawProve(
    input: ConfidentialWithdrawProofInputBytes,
  ): ConfidentialSigmaProofBytes =
    withConfidentialErrors {
      val writer = WasmByteWriter()
      writer.writeBytes(input.privateKey)
      writer.writeBytes(input.senderAddress)
      writer.writeBytes(input.tokenAddress)
      writer.writeU8(input.chainId.toInt())
      writer.writeU64(input.amount)
      writer.writeVecBytes(input.oldCommitments)
      writer.writeVecBytes(input.oldHandles)
      writer.writeVecBytes(input.newCommitments)
      writer.writeVecBytes(input.newHandles)
      writer.writeVecU64(input.newAmountChunks)
      writer.writeVecBytes(input.newRandomness)
      writer.writeOptBytes(input.auditorPublicKey)
      writer.writeVecBytes(input.newAuditorHandles)
      val out = requireHandle().withdraw_prove(writer.toJsUint8Array()).toKotlinByteArray()
      WasmByteReader(out).readSigmaProof()
    }

  @Throws(KryptoConfidentialException::class)
  public actual override fun withdrawVerify(
    input: ConfidentialWithdrawStatementBytes,
    proof: ConfidentialSigmaProofBytes,
  ): Boolean =
    withConfidentialErrors {
      val writer = WasmByteWriter()
      writer.writeBytes(input.senderAddress)
      writer.writeBytes(input.tokenAddress)
      writer.writeU8(input.chainId.toInt())
      writer.writeU64(input.amount)
      writer.writeBytes(input.publicKey)
      writer.writeVecBytes(input.oldCommitments)
      writer.writeVecBytes(input.oldHandles)
      writer.writeVecBytes(input.newCommitments)
      writer.writeVecBytes(input.newHandles)
      writer.writeOptBytes(input.auditorPublicKey)
      writer.writeVecBytes(input.newAuditorHandles)
      writer.writeSigmaProof(proof)
      requireHandle().withdraw_verify(writer.toJsUint8Array())
    }

  @Throws(KryptoConfidentialException::class)
  public actual override fun transferProve(
    input: ConfidentialTransferProofInputBytes,
  ): ConfidentialSigmaProofBytes =
    withConfidentialErrors {
      val writer = WasmByteWriter()
      writer.writeBytes(input.privateKey)
      writer.writeBytes(input.senderAddress)
      writer.writeBytes(input.recipientAddress)
      writer.writeBytes(input.tokenAddress)
      writer.writeU8(input.chainId.toInt())
      writer.writeBytes(input.recipientPublicKey)
      writer.writeVecBytes(input.oldCommitments)
      writer.writeVecBytes(input.oldHandles)
      writer.writeVecBytes(input.newCommitments)
      writer.writeVecBytes(input.newHandles)
      writer.writeVecU64(input.newAmountChunks)
      writer.writeVecBytes(input.newRandomness)
      writer.writeVecBytes(input.transferCommitments)
      writer.writeVecBytes(input.transferSenderHandles)
      writer.writeVecBytes(input.transferRecipientHandles)
      writer.writeVecU64(input.transferAmountChunks)
      writer.writeVecBytes(input.transferRandomness)
      writer.writeBool(input.hasEffectiveAuditor)
      writer.writeVecBytes(input.auditorPublicKeys)
      writer.writeVecBytes(input.effectiveNewBalanceHandles)
      writer.writeVecBytes(input.auditorTransferHandles)
      val out = requireHandle().transfer_prove(writer.toJsUint8Array()).toKotlinByteArray()
      WasmByteReader(out).readSigmaProof()
    }

  @Throws(KryptoConfidentialException::class)
  public actual override fun transferVerify(
    input: ConfidentialTransferStatementBytes,
    proof: ConfidentialSigmaProofBytes,
  ): Boolean =
    withConfidentialErrors {
      val writer = WasmByteWriter()
      writer.writeBytes(input.senderAddress)
      writer.writeBytes(input.recipientAddress)
      writer.writeBytes(input.tokenAddress)
      writer.writeU8(input.chainId.toInt())
      writer.writeBytes(input.senderPublicKey)
      writer.writeBytes(input.recipientPublicKey)
      writer.writeVecBytes(input.oldCommitments)
      writer.writeVecBytes(input.oldHandles)
      writer.writeVecBytes(input.newCommitments)
      writer.writeVecBytes(input.newHandles)
      writer.writeVecBytes(input.transferCommitments)
      writer.writeVecBytes(input.transferSenderHandles)
      writer.writeVecBytes(input.transferRecipientHandles)
      writer.writeBool(input.hasEffectiveAuditor)
      writer.writeVecBytes(input.auditorPublicKeys)
      writer.writeVecBytes(input.effectiveNewBalanceHandles)
      writer.writeVecBytes(input.auditorTransferHandles)
      writer.writeSigmaProof(proof)
      requireHandle().transfer_verify(writer.toJsUint8Array())
    }

  public actual companion object {
    @Throws(KryptoConfidentialException::class)
    public actual fun fromConfig(config: ConfidentialAssetConfig): ConfidentialAssetScheme =
      withConfidentialErrors { exports ->
        ConfidentialAssetScheme(exports.confidential_asset_scheme_from_config(config.encode()))
      }

    public actual fun fromPreset(preset: ConfidentialAssetPreset): ConfidentialAssetScheme =
      withConfidentialErrors { exports ->
        ConfidentialAssetScheme(
          exports.confidential_asset_scheme_from_preset(preset.toOrdinal())
        )
      }
  }
}

public actual fun batchEncryptionPresetConfig(preset: BatchEncryptionPreset): BatchEncryptionConfig =
  withConfidentialErrors { it.batch_encryption_preset_config(preset.toOrdinal()).decodeBatchConfig() }

public actual fun confidentialAssetPresetConfig(
  preset: ConfidentialAssetPreset,
): ConfidentialAssetConfig =
  withConfidentialErrors {
    it.confidential_asset_preset_config(preset.toOrdinal()).decodeAssetConfig()
  }

@Throws(KryptoConfidentialException::class)
public actual fun ristrettoSolveBoundedDiscreteLog(
  compressedPoint: ByteArray,
  bitWidth: UByte,
): ULong =
  withConfidentialErrors {
    val leBytes =
      it.ristretto_solve_bounded_discrete_log(compressedPoint.toJsUint8Array(), bitWidth.toInt())
        .toKotlinByteArray()
    WasmByteReader(leBytes).readU64()
  }

@Throws(KryptoConfidentialException::class)
public actual fun twistedEd25519PrivateKeyFromSignature(signature: ByteArray): ByteArray =
  withConfidentialErrors {
    it.twisted_ed25519_private_key_from_signature(signature.toJsUint8Array()).toKotlinByteArray()
  }

@Throws(KryptoConfidentialException::class)
public actual fun twistedElgamalCombine(
  leftCommitment: ByteArray,
  leftHandle: ByteArray,
  rightCommitment: ByteArray,
  rightHandle: ByteArray,
  subtract: Boolean,
): TwistedElGamalCiphertextBytes =
  withConfidentialErrors {
    it.twisted_elgamal_combine(
      leftCommitment.toJsUint8Array(),
      leftHandle.toJsUint8Array(),
      rightCommitment.toJsUint8Array(),
      rightHandle.toJsUint8Array(),
      subtract,
    ).decodeCiphertext()
  }

public actual fun twistedElgamalEncryptZeroRandomness(
  amount: ULong,
): TwistedElGamalCiphertextBytes =
  withConfidentialErrors {
    val writer = WasmByteWriter(8)
    writer.writeU64(amount)
    it.twisted_elgamal_encrypt_zero_randomness(writer.toJsUint8Array()).decodeCiphertext()
  }
