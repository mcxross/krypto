plugins {
  id("krypto.uniffi-module")
  id("krypto.publish")
}

kryptoModule {
  crateName.set("krypto-zkp-ffi")
  uniffiPackageName.set("xyz.mcxross.crypto.zkp")
  androidNamespace.set("xyz.mcxross.crypto.zkp")
  frameworkBaseName.set("KryptoZkp")
}
