plugins {
  id("krypto.uniffi-module")
  id("krypto.publish")
}

kryptoModule {
  crateName.set("krypto-pq-ffi")
  uniffiPackageName.set("xyz.mcxross.krypto.pq")
  androidNamespace.set("xyz.mcxross.krypto.pq")
  frameworkBaseName.set("KryptoPq")
}
