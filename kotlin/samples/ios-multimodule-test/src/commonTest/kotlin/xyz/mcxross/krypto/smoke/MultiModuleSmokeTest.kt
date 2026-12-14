package xyz.mcxross.krypto.smoke

import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import xyz.mcxross.krypto.confidential.BatchEncryptionPreset
import xyz.mcxross.krypto.confidential.BatchEncryptor
import xyz.mcxross.krypto.confidential.KryptoConfidentialException
import xyz.mcxross.krypto.core.KryptoCoreException
import xyz.mcxross.krypto.core.mnemonicGenerate
import xyz.mcxross.krypto.ibe.IbePreset
import xyz.mcxross.krypto.ibe.KryptoIbeException
import xyz.mcxross.krypto.ibe.bls12381DerivePublicKeyG2
import xyz.mcxross.krypto.ibe.IbeScheme

class MultiModuleSmokeTest {
  @Test
  fun linksAndRunsAllFiveModulesInOneBinary() {
    assertTrue(MultiModuleSmoke.verifyAllModulesWorkTogether())
  }

  @Test
  fun propagatesTypedUniffiExceptionsInMultiModuleNativeBinary() {
    assertFailsWith<KryptoCoreException> { mnemonicGenerate(11u) }
    assertFailsWith<KryptoIbeException> {
      val scheme = IbeScheme.fromPreset(IbePreset.SUI_SEAL)
      val sk = ByteArray(32).also { it[31] = 1 }
      val pk = bls12381DerivePublicKeyG2(sk)
      scheme.verifyUserSecretKey(ByteArray(47), "id".encodeToByteArray(), pk)
    }
    assertFailsWith<KryptoConfidentialException> {
      BatchEncryptor.fromPreset(BatchEncryptionPreset.APTOS)
        .encrypt(
          encryptionKeyBcs = byteArrayOf(0, 1),
          plaintextBcs = byteArrayOf(2),
          associatedDataBcs = byteArrayOf(3),
        )
    }
  }
}
