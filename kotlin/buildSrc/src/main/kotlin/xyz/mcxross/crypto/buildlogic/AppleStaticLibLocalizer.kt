package xyz.mcxross.crypto.buildlogic

import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import org.gradle.internal.os.OperatingSystem

object AppleStaticLibLocalizer {
  private data class AppleArchPlatform(
    val arch: String,
    val platform: String,
    val minVersion: String,
  )

  private val appleTargetSpecs =
    mapOf(
      "aarch64-apple-darwin" to AppleArchPlatform("arm64", "macos", "11.0"),
      "x86_64-apple-darwin" to AppleArchPlatform("x86_64", "macos", "11.0"),
      "aarch64-apple-ios" to AppleArchPlatform("arm64", "ios", "13.0"),
      "aarch64-apple-ios-sim" to AppleArchPlatform("arm64", "ios-simulator", "13.0"),
      "x86_64-apple-ios" to AppleArchPlatform("x86_64", "ios-simulator", "13.0"),
    )

  private fun findTool(name: String): String {
    val usrTool = File("/usr/bin/$name")
    if (usrTool.canExecute()) return usrTool.absolutePath
    val cltTool = File("/Library/Developer/CommandLineTools/usr/bin/$name")
    if (cltTool.canExecute()) return cltTool.absolutePath
    return name
  }

  private fun findRustObjcopy(toolchainBinDir: File): String {
    val rustlibDir = toolchainBinDir.parentFile?.resolve("lib/rustlib")
    if (rustlibDir != null && rustlibDir.isDirectory) {
      val bundled =
        rustlibDir
          .walkTopDown()
          .maxDepth(4)
          .firstOrNull { it.isFile && it.name == "rust-objcopy" && it.canExecute() }
      if (bundled != null) return bundled.absolutePath
    }
    val pathDirs =
      (System.getenv("PATH") ?: "").split(File.pathSeparator).filter { it.isNotBlank() }.map(::File)
    for (dir in pathDirs) {
      for (name in listOf("rust-objcopy", "llvm-objcopy")) {
        val candidate = dir.resolve(name)
        if (candidate.isFile && candidate.canExecute()) return candidate.absolutePath
      }
    }
    error(
      "Could not find rust-objcopy under ${rustlibDir?.absolutePath ?: toolchainBinDir.absolutePath} or PATH. Install it via `rustup component add llvm-tools`."
    )
  }

  /**
   * Relinks an Apple Rust staticlib archive with `ld -r -S -exported_symbols_list ... -u ...` so only
   * this module's UniFFI C ABI entrypoints remain globally visible (`T`), then strips dead
   * `panic = "abort"` unwind sections via `rust-objcopy` so multiple `krypto-*` modules link
   * together without duplicate symbols or exceeding Apple's 3-personality compact unwind limit.
   */
  fun localizeIfPresent(
    archive: File,
    rustTarget: String,
    crateIdent: String,
    toolchainBinDir: File,
  ) {
    if (!OperatingSystem.current().isMacOsX || !archive.isFile) {
      return
    }
    val spec = appleTargetSpecs[rustTarget] ?: return

    val nmTool = findTool("nm")
    val ldTool = findTool("ld")
    val arTool = findTool("ar")

    val nmProc =
      ProcessBuilder(nmTool, "-gU", "--defined-only", archive.absolutePath)
        .redirectError(ProcessBuilder.Redirect.DISCARD)
        .start()
    val nmOut = nmProc.inputStream.bufferedReader().readText()
    nmProc.waitFor()

    val prefixRegex = Regex("""^[0-9a-fA-F]+ [TDSBR] (_(?:uniffi|ffi)_${Regex.escape(crateIdent)}_.+)$""")
    val exportedSymbols =
      nmOut
        .lineSequence()
        .mapNotNull { line -> prefixRegex.matchEntire(line.trim())?.groupValues?.get(1) }
        .distinct()
        .sorted()
        .toList()

    if (exportedSymbols.isEmpty()) {
      error("No UniFFI C ABI symbols matching _(uniffi|ffi)_${crateIdent}_ found in ${archive.absolutePath}")
    }

    val tmpDir = Files.createTempDirectory("krypto-localize-${crateIdent}").toFile()
    try {
      val symsFile = tmpDir.resolve("exported_symbols.txt")
      symsFile.writeText(exportedSymbols.joinToString("\n", postfix = "\n"))

      val mergedObj = tmpDir.resolve("${crateIdent}_merged.o")
      val ldCmd =
        mutableListOf(
          ldTool,
          "-r",
          "-S",
          "-arch",
          spec.arch,
          "-platform_version",
          spec.platform,
          spec.minVersion,
          spec.minVersion,
          "-exported_symbols_list",
          symsFile.absolutePath,
        )
      for (sym in exportedSymbols) {
        ldCmd.add("-u")
        ldCmd.add(sym)
      }
      ldCmd.add(archive.absolutePath)
      ldCmd.add("-o")
      ldCmd.add(mergedObj.absolutePath)

      val ldProc = ProcessBuilder(ldCmd).redirectErrorStream(true).start()
      val ldOut = ldProc.inputStream.bufferedReader().readText()
      val ldExit = ldProc.waitFor()
      if (ldExit != 0) {
        error("ld -r failed ($ldExit) for ${archive.absolutePath}:\n$ldOut")
      }

      val objcopyTool = findRustObjcopy(toolchainBinDir)
      val cleanObj = tmpDir.resolve("${crateIdent}_clean.o")
      val objcopyProc =
        ProcessBuilder(
            objcopyTool,
            "-R",
            "__TEXT,__eh_frame",
            "-R",
            "__LD,__compact_unwind",
            "-R",
            "__TEXT,__gcc_except_tab",
            mergedObj.absolutePath,
            cleanObj.absolutePath,
          )
          .redirectErrorStream(true)
          .start()
      val objcopyOut = objcopyProc.inputStream.bufferedReader().readText()
      val objcopyExit = objcopyProc.waitFor()
      if (objcopyExit != 0) {
        error("rust-objcopy failed ($objcopyExit) for ${mergedObj.absolutePath}:\n$objcopyOut")
      }

      val tmpArchive = tmpDir.resolve(archive.name)
      val arProc =
        ProcessBuilder(arTool, "rcs", tmpArchive.absolutePath, cleanObj.absolutePath)
          .redirectErrorStream(true)
          .start()
      val arOut = arProc.inputStream.bufferedReader().readText()
      val arExit = arProc.waitFor()
      if (arExit != 0) {
        error("ar rcs failed ($arExit) for ${tmpArchive.absolutePath}:\n$arOut")
      }

      Files.move(tmpArchive.toPath(), archive.toPath(), StandardCopyOption.REPLACE_EXISTING)
    } finally {
      tmpDir.deleteRecursively()
    }
  }
}
