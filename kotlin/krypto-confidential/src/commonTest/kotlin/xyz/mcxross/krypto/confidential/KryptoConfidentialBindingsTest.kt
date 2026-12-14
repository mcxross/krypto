package xyz.mcxross.krypto.confidential

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class KryptoConfidentialBindingsTest {
  @Test
  fun batchEncryptorValidatesConfigAndRejectsMalformedKeysAcrossFfiBoundary() {
    val presetEncryptor = BatchEncryptor.fromPreset(BatchEncryptionPreset.APTOS)
    assertFailsWith<KryptoConfidentialException> {
      presetEncryptor.encrypt(
        encryptionKeyBcs = byteArrayOf(0, 1),
        plaintextBcs = byteArrayOf(2),
        associatedDataBcs = byteArrayOf(3),
      )
    }

    val customEncryptor =
      BatchEncryptor.fromConfig(
        batchEncryptionPresetConfig(BatchEncryptionPreset.APTOS)
          .copy(idHashDst = "CUSTOM_BATCH_HASH_ID".encodeToByteArray())
      )
    assertFailsWith<KryptoConfidentialException> {
      customEncryptor.encrypt(
        encryptionKeyBcs = byteArrayOf(0, 1),
        plaintextBcs = byteArrayOf(2),
        associatedDataBcs = byteArrayOf(3),
      )
    }

    assertFailsWith<KryptoConfidentialException> {
      BatchEncryptor.fromConfig(
        batchEncryptionPresetConfig(BatchEncryptionPreset.APTOS).copy(hkdfSalt = ByteArray(0))
      )
    }
  }

  @Test
  fun aptosPresetTwistedElGamalAndDiscreteLogRoundTrip() {
    val scheme = ConfidentialAssetScheme.fromPreset(ConfidentialAssetPreset.APTOS)
    val keyPair = scheme.generateKeypair()
    val encrypted =
      scheme.encrypt(
        publicKey = keyPair.publicKey,
        amount = 65_535uL,
        randomness = null,
      )

    assertEquals(32, keyPair.privateKey.size)
    assertEquals(32, keyPair.publicKey.size)
    assertEquals(32, encrypted.commitment.size)
    assertEquals(32, encrypted.handle.size)
    assertEquals(32, encrypted.randomness.size)
    assertEquals(
      65_535uL,
      scheme.decrypt(
        privateKey = keyPair.privateKey,
        commitment = encrypted.commitment,
        handle = encrypted.handle,
        bitWidth = 16u.toUByte(),
      ),
    )

    val combined =
      twistedElgamalCombine(
        leftCommitment = encrypted.commitment,
        leftHandle = encrypted.handle,
        rightCommitment = twistedElgamalEncryptZeroRandomness(0uL).commitment,
        rightHandle = twistedElgamalEncryptZeroRandomness(0uL).handle,
        subtract = false,
      )
    assertEquals(32, combined.commitment.size)
  }

  @Test
  fun batchRangeProofWorksWithAptosPresetAndCustomBitWidthAndDomain() {
    val aptos = ConfidentialAssetScheme.fromPreset(ConfidentialAssetPreset.APTOS)
    val keyPair = aptos.generateKeypair()
    val values = listOf(0uL, 1uL, 42uL, 65_535uL)
    val encrypted =
      values.map { value ->
        aptos.encrypt(
          publicKey = keyPair.publicKey,
          amount = value,
          randomness = null,
        )
      }
    val range =
      aptos.rangeProve(
        values = values,
        blindings = encrypted.map { it.randomness },
      )

    assertEquals(encrypted.size, range.commitments.size)
    range.commitments.zip(encrypted).forEach { (commitment, ciphertext) ->
      assertTrue(commitment.contentEquals(ciphertext.commitment))
    }
    assertTrue(
      aptos.rangeVerify(
        proof = range.proof,
        commitments = range.commitments,
      )
    )
    assertFalse(
      aptos.rangeVerify(
        proof = range.proof,
        commitments =
          range.commitments.mapIndexed { index, commitment ->
            if (index == 0) twistedElgamalEncryptZeroRandomness(1uL).commitment else commitment
          },
      )
    )

    val custom =
      ConfidentialAssetScheme.fromConfig(
        confidentialAssetPresetConfig(ConfidentialAssetPreset.APTOS)
          .copy(
            rangeProofDomain = "CustomChain/BulletproofRangeProof".encodeToByteArray(),
            rangeBitWidth = 32u.toUByte(),
          )
      )
    val bigValues = listOf(100_000uL, 1_000_000uL)
    val bigEncrypted =
      bigValues.map { value ->
        custom.encrypt(
          publicKey = keyPair.publicKey,
          amount = value,
          randomness = null,
        )
      }
    val customRange =
      custom.rangeProve(
        values = bigValues,
        blindings = bigEncrypted.map { it.randomness },
      )
    assertTrue(custom.rangeVerify(customRange.proof, customRange.commitments))
    assertFalse(aptos.rangeVerify(customRange.proof, customRange.commitments))

    assertFailsWith<KryptoConfidentialException> {
      ConfidentialAssetScheme.fromConfig(
        confidentialAssetPresetConfig(ConfidentialAssetPreset.APTOS)
          .copy(rangeBitWidth = 12u.toUByte())
      )
    }
  }

  @Test
  fun sigmaBindingsRegisterRotateKeysAndIsolateDomains() {
    val aptos = ConfidentialAssetScheme.fromPreset(ConfidentialAssetPreset.APTOS)
    val custom =
      ConfidentialAssetScheme.fromConfig(
        confidentialAssetPresetConfig(ConfidentialAssetPreset.APTOS)
          .copy(registrationProtocol = "CustomChain/RegistrationV1")
      )

    val sender = ByteArray(32).also { it[31] = 7 }
    val token = ByteArray(32).also { it[31] = 9 }
    val current = aptos.generateKeypair()
    val next = aptos.generateKeypair()
    val registration =
      aptos.registrationProve(
        privateKey = current.privateKey,
        senderAddress = sender,
        tokenAddress = token,
        chainId = 2u,
      )

    assertTrue(
      aptos.registrationVerify(
        publicKey = current.publicKey,
        senderAddress = sender,
        tokenAddress = token,
        chainId = 2u,
        proof = registration,
      )
    )
    assertFalse(
      custom.registrationVerify(
        publicKey = current.publicKey,
        senderAddress = sender,
        tokenAddress = token,
        chainId = 2u,
        proof = registration,
      )
    )

    val oldHandles =
      List(8) { index ->
        aptos
          .encrypt(
            publicKey = current.publicKey,
            amount = index.toULong(),
            randomness = null,
          )
          .handle
      }
    val rotation =
      aptos.keyRotationProve(
        currentPrivateKey = current.privateKey,
        newPrivateKey = next.privateKey,
        oldHandles = oldHandles,
        senderAddress = sender,
        tokenAddress = token,
        chainId = 2u,
      )

    assertTrue(rotation.newPublicKey.contentEquals(next.publicKey))
    assertTrue(
      aptos.keyRotationVerify(
        oldPublicKey = current.publicKey,
        newPublicKey = rotation.newPublicKey,
        oldHandles = oldHandles,
        newHandles = rotation.newHandles,
        senderAddress = sender,
        tokenAddress = token,
        chainId = 2u,
        proof = rotation.proof,
      )
    )
  }
}
