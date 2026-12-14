plugins {
  id("krypto.uniffi-module")
  id("krypto.publish")
}

kryptoModule {
  crateName.set("krypto-ibe-ffi")
  uniffiPackageName.set("xyz.mcxross.krypto.ibe")
  androidNamespace.set("xyz.mcxross.krypto.ibe")
  frameworkBaseName.set("KryptoIbe")
}
