plugins {
  id("krypto.uniffi-module")
  id("krypto.publish")
}

kryptoModule {
  crateName.set("krypto-confidential-ffi")
  uniffiPackageName.set("xyz.mcxross.crypto.confidential")
  androidNamespace.set("xyz.mcxross.crypto.confidential")
  frameworkBaseName.set("KryptoConfidential")
}
