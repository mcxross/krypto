plugins {
  id("krypto.uniffi-module")
  id("krypto.publish")
}

kryptoModule {
  crateName.set("krypto-core-ffi")
  uniffiPackageName.set("xyz.mcxross.crypto.core")
  androidNamespace.set("xyz.mcxross.crypto.core")
  frameworkBaseName.set("KryptoCore")
}
