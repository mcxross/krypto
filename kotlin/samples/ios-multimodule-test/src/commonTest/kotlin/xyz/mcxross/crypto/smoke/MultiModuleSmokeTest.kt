package xyz.mcxross.crypto.smoke

import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import xyz.mcxross.crypto.aptos.KryptoAptosException
import xyz.mcxross.crypto.aptos.aptosBatchEncrypt
import xyz.mcxross.crypto.core.KryptoCoreException
import xyz.mcxross.crypto.core.mnemonicGenerate

class MultiModuleSmokeTest {
  @Test
  fun linksAndRunsAllFiveModulesInOneBinary() {
    assertTrue(MultiModuleSmoke.verifyAllModulesWorkTogether())
  }

  @Test
  fun propagatesTypedUniffiExceptionsInMultiModuleNativeBinary() {
    assertFailsWith<KryptoCoreException> { mnemonicGenerate(11u) }
    assertFailsWith<KryptoAptosException> {
      aptosBatchEncrypt(
        encryptionKeyBcs = byteArrayOf(0, 1),
        plaintextBcs = byteArrayOf(2),
        associatedDataBcs = byteArrayOf(3),
      )
    }
  }
}
