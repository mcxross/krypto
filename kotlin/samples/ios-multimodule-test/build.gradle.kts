import org.jetbrains.kotlin.gradle.ExperimentalWasmDsl
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.plugin.mpp.KotlinNativeTarget

plugins {
  id("org.jetbrains.kotlin.multiplatform")
}

kotlin {
  jvmToolchain(17)

  jvm {
    compilerOptions {
      jvmTarget.set(JvmTarget.JVM_17)
    }
  }

  iosX64()
  iosArm64()
  iosSimulatorArm64()
  macosArm64()
  linuxX64()
  linuxArm64()

  @OptIn(ExperimentalWasmDsl::class)
  wasmJs {
    browser()
    nodejs()
  }

  js {
    useEsModules()
    browser()
    nodejs()
  }

  sourceSets {
    commonMain.dependencies {
      implementation(projects.kryptoCore)
      implementation(projects.kryptoPq)
      implementation(projects.kryptoIbe)
      implementation(projects.kryptoZkp)
      implementation(projects.kryptoConfidential)
    }

    commonTest.dependencies {
      implementation(libs.kotlin.test)
    }
  }

  targets.withType<KotlinNativeTarget>().configureEach {
    if (konanTarget.family.isAppleFamily) {
      binaries.framework {
        baseName = "KryptoSmokeTest"
        isStatic = true
      }
    }
  }
}
