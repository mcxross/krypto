plugins {
  id("krypto.uniffi-module")
  id("krypto.publish")
}

kryptoModule {
  crateName.set("krypto-confidential-ffi")
  uniffiPackageName.set("xyz.mcxross.krypto.confidential")
  androidNamespace.set("xyz.mcxross.krypto.confidential")
  frameworkBaseName.set("KryptoConfidential")
}
