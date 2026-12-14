plugins {
  id("krypto.uniffi-module")
  id("krypto.publish")
}

kryptoModule {
  crateName.set("krypto-core-ffi")
  uniffiPackageName.set("xyz.mcxross.krypto.core")
  androidNamespace.set("xyz.mcxross.krypto.core")
  frameworkBaseName.set("KryptoCore")
}
