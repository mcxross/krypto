package xyz.mcxross.krypto.ibe

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class KryptoIbeBindingsTest {
  @Test
  fun suiSealPresetIbeAndUskRoundtrip() {
    val scheme = IbeScheme.fromPreset(IbePreset.SUI_SEAL)
    val masterSk = ByteArray(32).also { it[31] = 7 }
    val pk = bls12381DerivePublicKeyG2(masterSk)
    val id = "0x1234abcd".encodeToByteArray()
    val usk = scheme.extractUserSecretKey(masterSk, id)

    assertEquals(96, pk.size)
    assertEquals(48, usk.size)
    assertTrue(scheme.verifyUserSecretKey(usk, id, pk))
    assertFalse(scheme.verifyUserSecretKey(usk, "other-id".encodeToByteArray(), pk))

    val share = ByteArray(32) { 0xab.toByte() }
    val baseKey = ByteArray(32) { 0xcd.toByte() }
    val objectId = "0x" + "01".repeat(32)

    val encrypted =
      scheme.encrypt(
        publicKeys = listOf(pk),
        id = id,
        shares = listOf(share),
        indices = listOf(1u),
        baseKey = baseKey,
        threshold = 1u,
        objectIds = listOf(objectId),
      )
    assertEquals(1, encrypted.encryptedShares.size)

    val decrypted =
      scheme.decrypt(
        nonce = encrypted.nonce,
        sk = usk,
        ciphertext = encrypted.encryptedShares[0],
        id = id,
        objectId = objectId,
        index = 1u,
      )
    assertTrue(decrypted.contentEquals(share))
  }

  @Test
  fun customIbeConfigSupportsFlexibleIdsAndDomainIsolation() {
    val seal = IbeScheme.fromPreset(IbePreset.SUI_SEAL)
    val customConfig =
      ibePresetConfig(IbePreset.SUI_SEAL)
        .copy(
          idDst = "CUSTOM-IBE-ID-01".encodeToByteArray(),
          popDst = "CUSTOM-IBE-POP-01".encodeToByteArray(),
          kdfDst = "CUSTOM-IBE-KDF-01".encodeToByteArray(),
          deriveKeyDst = "CUSTOM-IBE-KEY-01".encodeToByteArray(),
          objectIdLen = null,
        )
    val custom = IbeScheme.fromConfig(customConfig)
    assertNull(custom.config().objectIdLen)

    val masterSk = ByteArray(32).also { it[31] = 9 }
    val pk = bls12381DerivePublicKeyG2(masterSk)
    val id = "alice@example".encodeToByteArray()
    val customUsk = custom.extractUserSecretKey(masterSk, id)

    assertTrue(custom.verifyUserSecretKey(customUsk, id, pk))
    assertFalse(seal.verifyUserSecretKey(customUsk, id, pk))

    val share = ByteArray(32) { 0x55 }
    val baseKey = ByteArray(32) { 0x66 }
    val shortObjectId = "0x1234"
    val encrypted =
      custom.encrypt(
        publicKeys = listOf(pk),
        id = id,
        shares = listOf(share),
        indices = listOf(1u),
        baseKey = baseKey,
        threshold = 1u,
        objectIds = listOf(shortObjectId),
      )
    val decrypted =
      custom.decrypt(
        nonce = encrypted.nonce,
        sk = customUsk,
        ciphertext = encrypted.encryptedShares[0],
        id = id,
        objectId = shortObjectId,
        index = 1u,
      )
    assertTrue(decrypted.contentEquals(share))

    assertFailsWith<KryptoIbeException> {
      seal.decrypt(
        nonce = encrypted.nonce,
        sk = customUsk,
        ciphertext = encrypted.encryptedShares[0],
        id = id,
        objectId = shortObjectId,
        index = 1u,
      )
    }

    assertFailsWith<KryptoIbeException> {
      IbeScheme.fromConfig(ibePresetConfig(IbePreset.SUI_SEAL).copy(idDst = ByteArray(0)))
    }
  }

  @Test
  fun bls12381G1ElGamalDecryptRoundtrip() {
    val sk = ByteArray(32).also { it[31] = 5 }
    val pkG1 = bls12381DerivePublicKeyG1(sk)
    val one = ByteArray(32).also { it[31] = 1 }
    val c0 = bls12381DerivePublicKeyG1(one)
    val decrypted = bls12381ElgamalDecrypt(sk, c0, pkG1)
    assertEquals(48, decrypted.size)
  }
}
