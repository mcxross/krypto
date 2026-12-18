plugins {
  `kotlin-dsl`
  `java-gradle-plugin`
}

repositories {
  google {
    mavenContent {
      includeGroupAndSubgroups("androidx")
      includeGroupAndSubgroups("com.android")
      includeGroupAndSubgroups("com.google")
    }
  }
  mavenCentral()
  gradlePluginPortal()
}

dependencies {
  implementation("com.android.tools.build:gradle:8.11.2")
  implementation("org.jetbrains.kotlin:kotlin-gradle-plugin:2.3.0")
  implementation(
    "org.jetbrains.kotlin.plugin.atomicfu:org.jetbrains.kotlin.plugin.atomicfu.gradle.plugin:2.3.0"
  )
  implementation("dev.gobley.rust:dev.gobley.rust.gradle.plugin:0.3.7")
  implementation("dev.gobley.cargo:dev.gobley.cargo.gradle.plugin:0.3.7")
  implementation("dev.gobley.uniffi:dev.gobley.uniffi.gradle.plugin:0.3.7")
  implementation("com.vanniktech:gradle-maven-publish-plugin:0.35.0")
}

gradlePlugin {
  plugins {
    register("kryptoUniffiModule") {
      id = "krypto.uniffi-module"
      implementationClass = "xyz.mcxross.krypto.buildlogic.KryptoUniffiModulePlugin"
    }
    register("kryptoPublish") {
      id = "krypto.publish"
      implementationClass = "xyz.mcxross.krypto.buildlogic.KryptoPublishPlugin"
    }
  }
}
