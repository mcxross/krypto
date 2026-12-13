plugins {
  id("krypto.uniffi-module")
  id("krypto.publish")
}

kryptoModule {
  crateName.set("krypto-seal-ffi")
  uniffiPackageName.set("xyz.mcxross.crypto.seal")
  androidNamespace.set("xyz.mcxross.crypto.seal")
  frameworkBaseName.set("KryptoSeal")
}
