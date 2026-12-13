plugins {
  id("krypto.uniffi-module")
  id("krypto.publish")
}

kryptoModule {
  crateName.set("krypto-aptos-ffi")
  uniffiPackageName.set("xyz.mcxross.crypto.aptos")
  androidNamespace.set("xyz.mcxross.crypto.aptos")
  frameworkBaseName.set("KryptoAptos")
}
