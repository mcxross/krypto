plugins {
  id("krypto.uniffi-module")
  id("krypto.publish")
}

kryptoModule {
  crateName.set("krypto-pq-ffi")
  uniffiPackageName.set("xyz.mcxross.crypto.pq")
  androidNamespace.set("xyz.mcxross.crypto.pq")
  frameworkBaseName.set("KryptoPq")
}
