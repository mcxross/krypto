rootProject.name = "krypto"

enableFeaturePreview("TYPESAFE_PROJECT_ACCESSORS")

pluginManagement {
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
    mavenLocal()
  }
}

dependencyResolutionManagement {
  repositories {
    google {
      mavenContent {
        includeGroupAndSubgroups("androidx")
        includeGroupAndSubgroups("com.android")
        includeGroupAndSubgroups("com.google")
      }
    }
    mavenCentral()
    mavenLocal()
  }
}

plugins {
  id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
}

include(
  ":krypto-core",
  ":krypto-pq",
  ":krypto-ibe",
  ":krypto-zkp",
  ":krypto-confidential",
)

val includeSamples = providers.gradleProperty("includeSamples").orNull?.toBoolean() ?: true

if (includeSamples) {
  include(":samples:ios-multimodule-test")
}
