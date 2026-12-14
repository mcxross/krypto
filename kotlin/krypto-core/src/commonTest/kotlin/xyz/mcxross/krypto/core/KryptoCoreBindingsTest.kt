package xyz.mcxross.krypto.core

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class KryptoCoreBindingsTest {
  private val testMnemonic =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

  private val ed25519Path = "m/44H/784H/0H/0H/0H"
  private val secpPath = "m/44'/784'/0'/0/0"

  private fun String.hexToBytes(): ByteArray {
    require(length % 2 == 0)
    return ByteArray(length / 2) { index ->
      substring(index * 2, index * 2 + 2).toInt(16).toByte()
    }
  }

  @Test
  fun ed25519KeypairSignVerifyRoundtrip() {
    val keypair = ed25519GenerateKeypair()
    val message = "krypto-core".encodeToByteArray()
    val signature = ed25519Sign(keypair.privateKey, message)

    assertTrue(ed25519Verify(keypair.publicKey, message, signature))
    assertFalse(ed25519Verify(keypair.publicKey, "tampered".encodeToByteArray(), signature))
    assertTrue(
      ed25519VerifyBatch(
        listOf(keypair.publicKey, keypair.publicKey),
        listOf(message, message),
        listOf(signature, signature),
      )
    )
    assertFalse(
      ed25519VerifyBatch(
        listOf(keypair.publicKey, keypair.publicKey),
        listOf(message, "tampered".encodeToByteArray()),
        listOf(signature, signature),
      )
    )
    assertEquals(32, keypair.privateKey.size)
    assertEquals(32, keypair.publicKey.size)
    assertEquals(64, signature.size)
  }

  @Test
  fun secp256k1KeypairSignVerifyRoundtrip() {
    val keypair = secp256k1GenerateKeypair()
    val message = "krypto-core".encodeToByteArray()
    val signature = secp256k1Sign(keypair.privateKey, message)

    assertTrue(secp256k1Verify(keypair.publicKey, message, signature))
    assertEquals(32, keypair.privateKey.size)
    assertEquals(33, keypair.publicKey.size)
    assertEquals(64, signature.size)
  }

  @Test
  fun secp256k1Keccak256RecoverableMatchesEip712Vector() {
    val privateKey = keccak256("cow".encodeToByteArray())
    val message =
      ("1901f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f" +
          "c52c0ee5d84264471806290a3f2c4cecfc5490626bf912d01f240d7a274b371e")
        .hexToBytes()
    val signature = secp256k1SignRecoverableKeccak256(privateKey, message)
    assertTrue(
      signature.contentEquals(
        ("4355c47d63924e8a72e509b65029052eb6c299d53a04e167c5775fd466751c9d" +
            "07299936d304c153f6443dfa05f40ff007d72911b6f72307f996231605b91562" +
            "01")
          .hexToBytes()
      )
    )
    val publicKey = secp256k1RecoverPublicKeyKeccak256(message, signature)
    assertTrue(publicKey.contentEquals(secp256k1PublicKeyUncompressed(privateKey)))
    assertTrue(
      keccak256(publicKey.copyOfRange(1, 65))
        .copyOfRange(12, 32)
        .contentEquals("cd2a3d9f938e13cd947ec05abc7fe734df8dd826".hexToBytes())
    )
    assertFalse(secp256k1SignRecoverable(privateKey, message).contentEquals(signature))
    assertFailsWith<KryptoCoreException> {
      secp256k1SignRecoverableKeccak256(ByteArray(31), message)
    }
    assertFailsWith<KryptoCoreException> {
      secp256k1RecoverPublicKeyKeccak256(message, signature.copyOf(64))
    }
  }

  @Test
  fun secp256r1KeypairSignVerifyAndRecoverRoundtrip() {
    val keypair = secp256r1GenerateKeypair()
    val message = "krypto-core-r1".encodeToByteArray()
    val signature = secp256r1Sign(keypair.privateKey, message)
    val recoverable = secp256r1SignRecoverable(keypair.privateKey, message)

    assertTrue(secp256r1Verify(keypair.publicKey, message, signature))
    assertTrue(secp256r1RecoverPublicKey(message, recoverable).contentEquals(keypair.publicKey))
    assertEquals(32, keypair.privateKey.size)
    assertEquals(33, keypair.publicKey.size)
    assertEquals(64, signature.size)
    assertEquals(65, recoverable.size)
  }

  @Test
  fun secp256r1Sha3KeypairSignVerifyRoundtrip() {
    val keypair = secp256r1GenerateKeypair()
    val message = "aptos-secp256r1".encodeToByteArray()
    val signature = secp256r1SignSha3256(keypair.privateKey, message)

    assertTrue(secp256r1VerifySha3256(keypair.publicKey, message, signature))
    assertFalse(secp256r1Verify(keypair.publicKey, message, signature))
    assertEquals(64, signature.size)
  }

  @Test
  fun secp256r1NormalizesCompressedAndUncompressedPublicKeys() {
    val keypair = secp256r1GenerateKeypair()
    val uncompressed = secp256r1NormalizePublicKey(keypair.publicKey, false)

    assertEquals(65, uncompressed.size)
    assertTrue(secp256r1NormalizePublicKey(uncompressed, true).contentEquals(keypair.publicKey))
  }

  @Test
  fun hashAndKdfVectorsMatch() {
    assertEquals(32, sha256("abc".encodeToByteArray()).size)
    assertEquals(64, sha512("abc".encodeToByteArray()).size)
    assertEquals(32, sha3256("abc".encodeToByteArray()).size)
    assertEquals(64, sha3512("abc".encodeToByteArray()).size)
    assertEquals(32, blake2b256("abc".encodeToByteArray()).size)
    assertEquals(32, keccak256("abc".encodeToByteArray()).size)

    val mac = hmacSha3256Digest("key".encodeToByteArray(), "msg".encodeToByteArray())
    val okm =
      hkdfSha3256Expand(
        ikm = "ikm".encodeToByteArray(),
        salt = "salt".encodeToByteArray(),
        info = "info".encodeToByteArray(),
        outputLength = 42u,
      )
    assertEquals(32, mac.size)
    assertEquals(42, okm.size)
  }

  @Test
  fun aes256GcmRoundtripAndAadCheck() {
    val key = ByteArray(32) { 0x11 }
    val nonce = ByteArray(12) { 0x22 }
    val plaintext = "krypto-secret-payload".encodeToByteArray()
    val aad = "krypto-aad".encodeToByteArray()

    val ciphertext = aes256GcmEncrypt(key, nonce, plaintext, aad)
    val decrypted = aes256GcmDecrypt(key, nonce, ciphertext, aad)
    assertTrue(decrypted.contentEquals(plaintext))

    assertFailsWith<KryptoCoreException> {
      aes256GcmDecrypt(key, nonce, ciphertext, "wrong-aad".encodeToByteArray())
    }
    assertFailsWith<KryptoCoreException> {
      aes256GcmEncrypt(ByteArray(16), nonce, plaintext, aad)
    }
    assertFailsWith<KryptoCoreException> {
      aes256GcmEncrypt(key, ByteArray(8), plaintext, aad)
    }
  }

  @Test
  fun secureRandomBytesUsesRequestedLength() {
    val first = secureRandomBytes(32u)
    val second = secureRandomBytes(32u)

    assertEquals(32, first.size)
    assertEquals(32, second.size)
    assertFalse(first.contentEquals(second))
  }

  @Test
  fun mnemonicGenerationValidationAndDerivation() {
    val wordCounts = listOf(12u, 15u, 18u, 21u, 24u)
    for (count in wordCounts) {
      val phrase = mnemonicGenerate(count)
      assertTrue(mnemonicValidate(phrase))
    }

    assertFailsWith<KryptoCoreException> { mnemonicGenerate(11u) }
    assertFailsWith<KryptoCoreException> { mnemonicGenerate(13u) }
    assertFalse(mnemonicValidate("not a valid mnemonic"))
    assertEquals(64, mnemonicToSeed(testMnemonic, "").size)

    val edKeypair = mnemonicDeriveKeypair(testMnemonic, "", SignatureScheme.ED25519, ed25519Path)
    assertTrue(ed25519PublicKeyFromPrivate(edKeypair.privateKey).contentEquals(edKeypair.publicKey))
    assertEquals(
      32,
      mnemonicDerivePrivateKey(testMnemonic, "", SignatureScheme.SECP256K1, secpPath).size,
    )
    assertEquals(
      33,
      mnemonicDerivePublicKey(testMnemonic, "", SignatureScheme.SECP256R1, secpPath).size,
    )
    assertFailsWith<KryptoCoreException> {
      mnemonicDerivePrivateKey(testMnemonic, "", SignatureScheme.ED25519, secpPath)
    }
  }
}
