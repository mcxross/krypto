package xyz.mcxross.crypto.seal

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class KryptoSealBindingsTest {
  @Test
  fun aes256GcmRoundtripAndAadCheck() {
    val key = ByteArray(32) { 0x11 }
    val nonce = ByteArray(12) { 0x22 }
    val plaintext = "seal-secret-payload".encodeToByteArray()
    val aad = "seal-aad".encodeToByteArray()

    val ciphertext = sealAesGcmEncrypt(key, nonce, plaintext, aad)
    val decrypted = sealAesGcmDecrypt(key, nonce, ciphertext, aad)
    assertTrue(decrypted.contentEquals(plaintext))

    assertFailsWith<KryptoSealException> {
      sealAesGcmDecrypt(key, nonce, ciphertext, "wrong-aad".encodeToByteArray())
    }
    assertFailsWith<KryptoSealException> {
      sealAesGcmEncrypt(ByteArray(16), nonce, plaintext, aad)
    }
  }

  @Test
  fun sealIbeAndUskRoundtrip() {
    val masterSk = ByteArray(32).also { it[31] = 7 }
    val pk = sealDerivePk(masterSk)
    val id = "0x1234abcd".encodeToByteArray()
    val usk = sealExtractUsk(masterSk, id)

    assertTrue(sealVerifyUserSecretKey(usk, id, pk))
    assertFalse(sealVerifyUserSecretKey(usk, "other-id".encodeToByteArray(), pk))

    val share = ByteArray(32) { 0xab.toByte() }
    val baseKey = ByteArray(32) { 0xcd.toByte() }
    val objectId = "0x" + "01".repeat(32)

    val encrypted =
      sealIbeEncrypt(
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
      sealIbeDecrypt(
        nonce = encrypted.nonce,
        sk = usk,
        ciphertext = encrypted.encryptedShares[0],
        id = id,
        objectId = objectId,
        index = 1u,
      )
    assertTrue(decrypted.contentEquals(share))
  }
}
