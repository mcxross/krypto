plugins {
  id("krypto.uniffi-module")
  id("krypto.publish")
}

kryptoModule {
  crateName.set("krypto-ibe-ffi")
  uniffiPackageName.set("xyz.mcxross.crypto.ibe")
  androidNamespace.set("xyz.mcxross.crypto.ibe")
  frameworkBaseName.set("KryptoIbe")
}
