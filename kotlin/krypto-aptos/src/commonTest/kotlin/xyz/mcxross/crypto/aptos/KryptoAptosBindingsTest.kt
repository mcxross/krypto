package xyz.mcxross.crypto.aptos

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class KryptoAptosBindingsTest {
  @Test
  fun aptosBatchEncryptionRejectsMalformedKeysAcrossTheFfiBoundary() {
    assertFailsWith<KryptoAptosException> {
      aptosBatchEncrypt(
        encryptionKeyBcs = byteArrayOf(0, 1),
        plaintextBcs = byteArrayOf(2),
        associatedDataBcs = byteArrayOf(3),
      )
    }
  }

  @Test
  fun aptosConfidentialTwistedElGamalAndDiscreteLogRoundTrip() {
    val keyPair = twistedEd25519GenerateKeypair()
    val encrypted =
      twistedElgamalEncrypt(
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
      twistedElgamalDecrypt(
        privateKey = keyPair.privateKey,
        commitment = encrypted.commitment,
        handle = encrypted.handle,
        bitWidth = 16u.toUByte(),
      ),
    )
  }

  @Test
  fun aptosConfidentialBatchRangeProofUsesOnChainParameters() {
    val keyPair = twistedEd25519GenerateKeypair()
    val values = listOf(0uL, 1uL, 42uL, 65_535uL)
    val encrypted =
      values.map { value ->
        twistedElgamalEncrypt(
          publicKey = keyPair.publicKey,
          amount = value,
          randomness = null,
        )
      }
    val range =
      aptosConfidentialRangeProve(
        values = values,
        blindings = encrypted.map { it.randomness },
      )

    assertEquals(encrypted.size, range.commitments.size)
    range.commitments.zip(encrypted).forEach { (commitment, ciphertext) ->
      assertTrue(commitment.contentEquals(ciphertext.commitment))
    }
    assertTrue(
      aptosConfidentialRangeVerify(
        proof = range.proof,
        commitments = range.commitments,
      )
    )
    assertFalse(
      aptosConfidentialRangeVerify(
        proof = range.proof,
        commitments =
          range.commitments.mapIndexed { index, commitment ->
            if (index == 0) twistedElgamalEncryptZeroRandomness(1uL).commitment else commitment
          },
      )
    )
  }

  @Test
  fun aptosConfidentialSigmaBindingsRegisterAndRotateKeys() {
    val sender = ByteArray(32).also { it[31] = 7 }
    val token = ByteArray(32).also { it[31] = 9 }
    val current = twistedEd25519GenerateKeypair()
    val next = twistedEd25519GenerateKeypair()
    val registration =
      aptosConfidentialRegistrationProve(
        privateKey = current.privateKey,
        senderAddress = sender,
        tokenAddress = token,
        chainId = 2u,
      )

    assertTrue(
      aptosConfidentialRegistrationVerify(
        publicKey = current.publicKey,
        senderAddress = sender,
        tokenAddress = token,
        chainId = 2u,
        proof = registration,
      )
    )

    val oldHandles =
      List(8) { index ->
        twistedElgamalEncrypt(
            publicKey = current.publicKey,
            amount = index.toULong(),
            randomness = null,
          )
          .handle
      }
    val rotation =
      aptosConfidentialKeyRotationProve(
        currentPrivateKey = current.privateKey,
        newPrivateKey = next.privateKey,
        oldHandles = oldHandles,
        senderAddress = sender,
        tokenAddress = token,
        chainId = 2u,
      )

    assertTrue(rotation.newPublicKey.contentEquals(next.publicKey))
    assertTrue(
      aptosConfidentialKeyRotationVerify(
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
