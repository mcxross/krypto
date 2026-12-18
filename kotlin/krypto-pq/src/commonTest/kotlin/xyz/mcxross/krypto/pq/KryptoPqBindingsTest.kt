package xyz.mcxross.krypto.pq

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class KryptoPqBindingsTest {
  private val testMnemonic =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

  private fun String.hexToBytes(): ByteArray {
    require(length % 2 == 0)
    return ByteArray(length / 2) { index ->
      substring(index * 2, index * 2 + 2).toInt(16).toByte()
    }
  }

  @Test
  fun mldsa65KeygenSignVerifyRoundtrip() {
    val kp = mldsa65GenerateKeypair()
    assertEquals(1952, kp.publicKey.size)
    assertEquals(32, kp.privateKey.size)

    val msg = "post-quantum sui tx".encodeToByteArray()
    val sig = mldsa65Sign(kp.privateKey, msg)
    assertEquals(3309, sig.size)

    assertTrue(mldsa65Verify(kp.publicKey, msg, sig))
    assertFalse(mldsa65Verify(kp.publicKey, "tampered".encodeToByteArray(), sig))
    assertFalse(
      mldsa65Verify(
        kp.publicKey,
        msg,
        sig.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() },
      )
    )
  }

  @Test
  fun mldsa65StatefulSignerCachesExpandedKey() {
    val seed = ByteArray(32) { it.toByte() }
    val signer = MlDsa65Signer.fromSeed(seed)
    val pk = signer.publicKey()
    assertEquals(1952, pk.size)
    assertTrue(signer.seed().contentEquals(seed))
    assertTrue(mldsa65PublicKeyFromSeed(seed).contentEquals(pk))

    val message = "cached signer message".encodeToByteArray()
    val sig = signer.sign(message)
    assertEquals(3309, sig.size)
    assertTrue(mldsa65Verify(pk, message, sig))

    val mnemonicSigner = MlDsa65Signer.fromMnemonic(testMnemonic, "", null)
    val sig2 = mnemonicSigner.sign(message)
    assertTrue(mldsa65Verify(mnemonicSigner.publicKey(), message, sig2))
    assertTrue(
      mldsa65VerifyBatch(
        listOf(pk, mnemonicSigner.publicKey()),
        listOf(message, message),
        listOf(sig, sig2),
      )
    )
    assertFalse(
      mldsa65VerifyBatch(
        listOf(pk, mnemonicSigner.publicKey()),
        listOf(message, "tampered".encodeToByteArray()),
        listOf(sig, sig2),
      )
    )
  }

  @Test
  fun mldsa65MatchesSuiGoldenAddressVector() {
    val pk = mldsa65PublicKeyFromSeed(ByteArray(32) { 2 })
    assertEquals(1952, pk.size)

    val address = mldsa65SuiAddressBytes(pk)
    assertEquals(32, address.size)
    assertTrue(
      address.contentEquals(
        "a44576e02f83a9e1bddac6fd742a77931d1689d9a61122eb3125dee425f6dd36".hexToBytes()
      )
    )

    val bip39Seed = "000102030405060708090a0b0c0d0e0f".hexToBytes()
    val seedDerived = mldsa65DeriveKeypairFromSeed(bip39Seed, null)
    assertTrue(
      mldsa65PublicKeyFromSeed(seedDerived.privateKey).contentEquals(seedDerived.publicKey)
    )

    val derived = mldsa65DeriveKeypair(testMnemonic, "", null)
    assertTrue(mldsa65PublicKeyFromSeed(derived.privateKey).contentEquals(derived.publicKey))

    assertFailsWith<KryptoPqException> { mldsa65PublicKeyFromSeed(ByteArray(31)) }
    assertFailsWith<KryptoPqException> {
      mldsa65DeriveKeypair(testMnemonic, "", "m/94'/784'/0'/0/0")
    }
    assertFailsWith<KryptoPqException> {
      mldsa65Verify(ByteArray(1951), ByteArray(1), ByteArray(3309))
    }
  }
}
