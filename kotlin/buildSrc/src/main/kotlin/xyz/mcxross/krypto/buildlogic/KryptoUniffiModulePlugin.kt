package xyz.mcxross.krypto.buildlogic

import com.android.build.api.dsl.LibraryExtension
import gobley.gradle.Variant
import gobley.gradle.cargo.dsl.CargoExtension
import gobley.gradle.cargo.dsl.linux
import gobley.gradle.cargo.dsl.mingw
import gobley.gradle.cargo.dsl.wasm
import gobley.gradle.cargo.tasks.CargoBuildTask
import gobley.gradle.cargo.tasks.CargoTask
import gobley.gradle.cargo.tasks.RustUpTargetAddTask
import gobley.gradle.rust.dsl.RustExtension
import gobley.gradle.rust.targets.RustAndroidTarget
import gobley.gradle.rust.targets.RustPosixTarget
import gobley.gradle.rust.targets.RustTarget
import gobley.gradle.uniffi.dsl.UniFfiExtension
import gobley.gradle.uniffi.tasks.BuildUniffiBindingsTask
import gobley.gradle.uniffi.tasks.InstallUniffiBindgenTask
import java.io.File
import org.gradle.api.JavaVersion
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.artifacts.VersionCatalogsExtension
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Delete
import org.gradle.internal.os.OperatingSystem
import org.gradle.jvm.tasks.Jar
import org.gradle.kotlin.dsl.configure
import org.gradle.kotlin.dsl.create
import org.gradle.kotlin.dsl.getByType
import org.gradle.kotlin.dsl.named
import org.gradle.kotlin.dsl.register
import org.gradle.kotlin.dsl.withType
import org.jetbrains.kotlin.gradle.ExperimentalWasmDsl
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.KotlinMultiplatformExtension
import org.jetbrains.kotlin.gradle.plugin.mpp.KotlinNativeTarget

abstract class KryptoModuleExtension {
  abstract val crateName: Property<String>
  abstract val wasmCrateName: Property<String>
  abstract val uniffiPackageName: Property<String>
  abstract val androidNamespace: Property<String>
  abstract val frameworkBaseName: Property<String>
}

class KryptoUniffiModulePlugin : Plugin<Project> {
  override fun apply(project: Project) {
    val ext = project.extensions.create<KryptoModuleExtension>("kryptoModule")
    val moduleSuffix = project.name.removePrefix("krypto-").replace('-', '.')
    ext.crateName.convention("${project.name}-ffi")
    ext.wasmCrateName.convention("${project.name}-wasm")
    ext.uniffiPackageName.convention("xyz.mcxross.krypto.$moduleSuffix")
    ext.androidNamespace.convention("xyz.mcxross.krypto.$moduleSuffix")
    ext.frameworkBaseName.convention("Krypto" + moduleSuffix.replaceFirstChar { it.uppercase() })

    project.group = (project.findProperty("krypto.group") as String?) ?: "xyz.mcxross.krypto"
    project.version = (project.findProperty("krypto.version") as String?) ?: "0.1.0-SNAPSHOT"

    project.pluginManager.apply("org.jetbrains.kotlin.multiplatform")
    project.pluginManager.apply("com.android.library")
    project.pluginManager.apply("dev.gobley.rust")
    project.pluginManager.apply("dev.gobley.cargo")
    project.pluginManager.apply("dev.gobley.uniffi")
    project.pluginManager.apply("org.jetbrains.kotlin.plugin.atomicfu")

    val libs = project.extensions.getByType<VersionCatalogsExtension>().named("libs")
    val repoRoot = project.rootProject.layout.projectDirectory.asFile.parentFile
    val workspaceTargetDir = project.rootProject.layout.projectDirectory.dir("../target")
    val zigWrapperDir = File(repoRoot, "scripts/zig")

    val resolvedCargoPath =
      project.providers
        .gradleProperty("krypto.cargoPath")
        .orElse(
          project.providers
            .exec {
              workingDir = repoRoot
              commandLine("rustup", "which", "cargo")
            }
            .standardOutput
            .asText
            .map { it.trim() }
        )
    val resolvedRustcPath = resolvedCargoPath.map {
      File(it).parentFile.resolve("rustc").absolutePath
    }

    project.extensions.configure<RustExtension> {
      toolchainDirectory.set(resolvedCargoPath.map { File(it).parentFile })
    }

    val cleanUniffiBindings =
      project.tasks.register<Delete>("cleanUniffiBindings") {
        delete(project.layout.buildDirectory.dir("generated/uniffi"))
      }

    project.tasks.withType<BuildUniffiBindingsTask>().configureEach {
      dependsOn(cleanUniffiBindings)
      outputs.cacheIf { false }
      doLast {
        project.layout.buildDirectory
          .dir("generated/uniffi/stubMain")
          .get()
          .asFile
          .deleteRecursively()
      }
    }

    val wasmOutputDir = project.layout.buildDirectory.dir("generated/kryptoWasm")
    val buildKryptoWasm =
      project.tasks.register<BuildKryptoWasmTask>("buildKryptoWasm") {
        group = "build"
        description =
          "Builds wasm32-unknown-unknown Rust crate and generates webMain/wasmJs/js wrappers."
        wasmCrateName.set(ext.wasmCrateName)
        packageName.set(ext.uniffiPackageName)
        exportsInterfaceName.set(ext.frameworkBaseName.map { "${it}WasmExports" })
        cargoExecutable.fileProvider(resolvedCargoPath.map(::File))
        workspaceDir.set(repoRoot)
        this.zigWrapperDir.set(zigWrapperDir)
        outputDir.set(wasmOutputDir)
      }

    val hostTarget = hostRustTarget()
    val configuredJvmTargets =
      project.providers
        .gradleProperty("krypto.jvmNativeTargets")
        .map { value -> value.split(',').map { it.trim() }.filter { it.isNotEmpty() } }
        .orElse(listOf(hostTarget))

    val jvmNativeResourceDirs =
      mapOf(
        "aarch64-apple-darwin" to "darwin-aarch64",
        "x86_64-apple-darwin" to "darwin-x86-64",
        "aarch64-unknown-linux-gnu" to "linux-aarch64",
        "x86_64-unknown-linux-gnu" to "linux-x86-64",
      )

    val jvmNativeCargoTasks =
      mapOf(
        "aarch64-apple-darwin" to "cargoBuildMacOSArm64Release",
        "x86_64-apple-darwin" to "cargoBuildMacOSX64Release",
        "aarch64-unknown-linux-gnu" to "cargoBuildLinuxArm64Release",
        "x86_64-unknown-linux-gnu" to "cargoBuildLinuxX64Release",
      )

    project.extensions.configure<KotlinMultiplatformExtension> {
      jvmToolchain(17)

      jvm {
        compilerOptions {
          jvmTarget.set(JvmTarget.JVM_17)
        }
      }

      androidTarget {
        publishLibraryVariants("release")
        compilerOptions {
          jvmTarget.set(JvmTarget.JVM_11)
        }
      }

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

      applyDefaultHierarchyTemplate()

      sourceSets.named("webMain") {
        languageSettings.optIn("kotlin.js.ExperimentalWasmJsInterop")
        kotlin.srcDir(buildKryptoWasm.map { it.outputDir.dir("webMain/kotlin").get() })
      }

      sourceSets.named("wasmJsMain") {
        languageSettings.optIn("kotlin.js.ExperimentalWasmJsInterop")
        kotlin.srcDir(buildKryptoWasm.map { it.outputDir.dir("wasmJsMain/kotlin").get() })
      }

      sourceSets.named("jsMain") {
        languageSettings.optIn("kotlin.js.ExperimentalWasmJsInterop")
        kotlin.srcDir(buildKryptoWasm.map { it.outputDir.dir("jsMain/kotlin").get() })
      }

      sourceSets.named("commonTest") {
        dependencies {
          implementation(libs.findLibrary("kotlin-test").get())
        }
      }

      sourceSets.named("jvmMain") {
        resources.srcDir(project.layout.buildDirectory.dir("generated/jvmNativeResources"))
      }

      targets.withType<KotlinNativeTarget>().configureEach {
        if (konanTarget.family.isAppleFamily) {
          binaries.framework {
            baseName = ext.frameworkBaseName.get()
            isStatic = true
          }
        }
      }
    }

    project.extensions.configure<LibraryExtension> {
      namespace = ext.androidNamespace.get()
      compileSdk = libs.findVersion("android-compileSdk").get().requiredVersion.toInt()
      defaultConfig {
        minSdk = libs.findVersion("android-minSdk").get().requiredVersion.toInt()
      }
      compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
      }
      sourceSets.named("main") {
        manifest.srcFile("src/androidMain/AndroidManifest.xml")
      }
      packaging {
        jniLibs {
          useLegacyPackaging = false
        }
      }
    }

    project.extensions.configure<CargoExtension> {
      packageDirectory.set(
        ext.crateName.map { crate ->
          project.rootProject.layout.projectDirectory.dir("../ffi/$crate")
        }
      )
      nativeVariant.set(Variant.Release)
      jvmVariant.set(Variant.Release)
      builds.linux {
        embedRustLibrary.set(false)
      }
      builds.mingw {
        embedRustLibrary.set(false)
      }
      builds.wasm {
        embedRustLibrary.set(false)
      }
    }

    val uniffiTarget: RustTarget =
      when (project.providers.gradleProperty("krypto.uniffiBuildTarget").orNull) {
        "androidArm64" -> RustAndroidTarget.Arm64
        else -> defaultHostGobleyTarget()
      }

    project.extensions.configure<UniFfiExtension> {
      generateFromLibrary {
        packageName.set(ext.uniffiPackageName)
        build.set(uniffiTarget)
        variant.set(Variant.Release)
      }
    }

    val zigAarch64Wrapper = project.providers.provider { "zig-cc-aarch64-linux-gnu" }
    val zigX86Wrapper = project.providers.provider { "zig-cc-x86_64-linux-gnu" }

    project.tasks.withType<CargoTask>().configureEach {
      cargo.set(resolvedCargoPath.map(::File))
      additionalEnvironment.put("RUSTC", resolvedRustcPath)
      additionalEnvironmentPath.add(zigWrapperDir)
      additionalEnvironment.put("IPHONEOS_DEPLOYMENT_TARGET", "13.0")
      additionalEnvironment.put("MACOSX_DEPLOYMENT_TARGET", "11.0")
      additionalEnvironment.put("CFLAGS_aarch64_apple_ios_sim", "-march=armv8.2-a+nosha3")
      additionalEnvironment.put("CFLAGS_aarch64-apple-ios-sim", "-march=armv8.2-a+nosha3")
      additionalEnvironment.put("CC_aarch64_unknown_linux_gnu", zigAarch64Wrapper)
      additionalEnvironment.put("CXX_aarch64_unknown_linux_gnu", zigAarch64Wrapper)
      additionalEnvironment.put("CC_x86_64_unknown_linux_gnu", zigX86Wrapper)
      additionalEnvironment.put("CXX_x86_64_unknown_linux_gnu", zigX86Wrapper)
      additionalEnvironment.put("CC_aarch64-unknown-linux-gnu", zigAarch64Wrapper)
      additionalEnvironment.put("CXX_aarch64-unknown-linux-gnu", zigAarch64Wrapper)
      additionalEnvironment.put("CC_x86_64-unknown-linux-gnu", zigX86Wrapper)
      additionalEnvironment.put("CXX_x86_64-unknown-linux-gnu", zigX86Wrapper)
      additionalEnvironment.put("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER", zigAarch64Wrapper)
      additionalEnvironment.put("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER", zigX86Wrapper)
      for (target in
        listOf(
          "aarch64_unknown_linux_gnu",
          "x86_64_unknown_linux_gnu",
          "aarch64-unknown-linux-gnu",
          "x86_64-unknown-linux-gnu",
        )) {
        additionalEnvironment.put("AR_$target", "zig-ar")
        additionalEnvironment.put("RANLIB_$target", "zig-ranlib")
      }
    }

    project.afterEvaluate {
      val crate = ext.crateName.get()
      val crateIdent = crate.replace('-', '_')

      val jvmNativeLibNames =
        mapOf(
          "aarch64-apple-darwin" to "lib${crateIdent}.dylib",
          "x86_64-apple-darwin" to "lib${crateIdent}.dylib",
          "aarch64-unknown-linux-gnu" to "lib${crateIdent}.so",
          "x86_64-unknown-linux-gnu" to "lib${crateIdent}.so",
        )

      val buildJvmNativeLibs =
        project.tasks.register("buildJvmNativeLibs") {
          group = "build"
          description = "Builds Rust cdylib(s) for JVM JNA loading."
          dependsOn(
            configuredJvmTargets.get().map { project.tasks.named(jvmNativeCargoTasks.getValue(it)) }
          )
        }

      val prepareJvmNativeResources =
        project.tasks.register<PrepareJvmNativeResourcesTask>("prepareJvmNativeResources") {
          dependsOn(buildJvmNativeLibs)
          targets.set(configuredJvmTargets)
          resourceDirs.set(jvmNativeResourceDirs)
          libNames.set(jvmNativeLibNames)
          this.workspaceTargetDir.set(workspaceTargetDir)
          outputDir.set(project.layout.buildDirectory.dir("generated/jvmNativeResources"))
          outputs.upToDateWhen { false }
          notCompatibleWithConfigurationCache("Copies native artifacts.")
        }

      project.tasks.named("jvmProcessResources") {
        dependsOn(prepareJvmNativeResources)
      }
      project.tasks.named<Jar>("jvmJar") {
        dependsOn(prepareJvmNativeResources)
      }

      project.tasks
        .matching { task ->
          task.name in
            setOf(
              "compileKotlinWasmJs",
              "compileKotlinJs",
              "compileWebMainKotlinMetadata",
              "wasmJsSourcesJar",
              "jsSourcesJar",
            )
        }
        .configureEach {
          dependsOn(buildKryptoWasm)
        }

      // Localize non-UniFFI symbols inside Apple and Linux staticlibs so multiple krypto-* modules
      // link together cleanly.
      val appleTripleByTaskPrefix =
        mapOf(
          "MacOSArm64" to "aarch64-apple-darwin",
          "MacOSX64" to "x86_64-apple-darwin",
          "IosArm64" to "aarch64-apple-ios",
          "IosSimulatorArm64" to "aarch64-apple-ios-sim",
        )
      val linuxTripleByTaskPrefix =
        mapOf(
          "LinuxArm64" to "aarch64-unknown-linux-gnu",
          "LinuxX64" to "x86_64-unknown-linux-gnu",
        )
      project.tasks.withType<CargoBuildTask>().configureEach {
        val taskName = name
        val appleMatch =
          appleTripleByTaskPrefix.entries.firstOrNull { (prefix, _) -> taskName.contains(prefix) }
        val linuxMatch =
          linuxTripleByTaskPrefix.entries.firstOrNull { (prefix, _) -> taskName.contains(prefix) }
        val triple = appleMatch?.value ?: linuxMatch?.value
        if (triple != null) {
          val variantDir = if (taskName.endsWith("Debug")) "debug" else "release"
          val archiveFile =
            workspaceTargetDir.asFile.resolve("$triple/$variantDir/lib${crateIdent}.a")
          val toolchainBinDirProvider = resolvedCargoPath.map { File(it).parentFile }
          val isApple = appleMatch != null
          doLast {
            if (isApple) {
              AppleStaticLibLocalizer.localizeIfPresent(
                archive = archiveFile,
                rustTarget = triple,
                crateIdent = crateIdent,
                toolchainBinDir = toolchainBinDirProvider.get(),
              )
            } else {
              LinuxStaticLibLocalizer.localizeIfPresent(
                archive = archiveFile,
                rustTarget = triple,
                crateIdent = crateIdent,
                toolchainBinDir = toolchainBinDirProvider.get(),
                zigWrapperDir = zigWrapperDir,
              )
            }
          }
        }
      }
    }

    if (project.providers.gradleProperty("krypto.prebuiltRust").orNull.toBoolean()) {
      project.tasks.withType<CargoBuildTask>().configureEach { enabled = false }
      project.tasks.withType<BuildKryptoWasmTask>().configureEach { enabled = false }
      project.tasks.withType<RustUpTargetAddTask>().configureEach { enabled = false }
      project.tasks.withType<InstallUniffiBindgenTask>().configureEach { enabled = false }
      project.tasks.withType<BuildUniffiBindingsTask>().configureEach { enabled = false }
      cleanUniffiBindings.configure { enabled = false }
    }
  }

  private fun defaultHostGobleyTarget(): RustTarget {
    val os = OperatingSystem.current()
    val arch = System.getProperty("os.arch").lowercase()
    val isArm64 = arch.contains("aarch64") || arch.contains("arm64")
    return when {
      os.isMacOsX -> if (isArm64) RustPosixTarget.MacOSArm64 else RustPosixTarget.MacOSX64
      os.isLinux -> if (isArm64) RustPosixTarget.LinuxArm64 else RustPosixTarget.LinuxX64
      else -> error("Unsupported host OS for default UniFFI build target: ${os.name}")
    }
  }

  private fun hostRustTarget(): String {
    val os = OperatingSystem.current()
    val arch = System.getProperty("os.arch").lowercase()
    return when {
      os.isMacOsX ->
        if (arch.contains("aarch64") || arch.contains("arm64")) {
          "aarch64-apple-darwin"
        } else {
          "x86_64-apple-darwin"
        }
      os.isLinux ->
        if (arch.contains("aarch64") || arch.contains("arm64")) {
          "aarch64-unknown-linux-gnu"
        } else {
          "x86_64-unknown-linux-gnu"
        }
      else -> error("Unsupported host OS for Rust target detection: ${os.name}")
    }
  }
}
