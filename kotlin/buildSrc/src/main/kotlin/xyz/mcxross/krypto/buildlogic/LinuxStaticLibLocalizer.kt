package xyz.mcxross.krypto.buildlogic

import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import org.gradle.internal.os.OperatingSystem

object LinuxStaticLibLocalizer {
  private val linuxTargets =
    setOf(
      "aarch64-unknown-linux-gnu",
      "x86_64-unknown-linux-gnu",
    )

  private fun findOnPath(vararg names: String): String? {
    val pathDirs =
      (System.getenv("PATH") ?: "").split(File.pathSeparator).filter { it.isNotBlank() }.map(::File)
    for (name in names) {
      for (dir in pathDirs) {
        val candidate = dir.resolve(name)
        if (candidate.isFile && candidate.canExecute()) return candidate.absolutePath
      }
    }
    return null
  }

  private fun findNmTool(): String {
    val usrNm = File("/usr/bin/nm")
    if (usrNm.canExecute()) return usrNm.absolutePath
    return findOnPath("llvm-nm", "nm") ?: "nm"
  }

  private fun findRustTool(
    toolchainBinDir: File,
    bundledName: String,
    vararg pathFallbacks: String,
  ): String {
    val rustlibDir = toolchainBinDir.parentFile?.resolve("lib/rustlib")
    if (rustlibDir != null && rustlibDir.isDirectory) {
      val bundled =
        rustlibDir.walkTopDown().maxDepth(4).firstOrNull {
          it.isFile && it.name == bundledName && it.canExecute()
        }
      if (bundled != null) return bundled.absolutePath
    }
    findOnPath(*pathFallbacks)?.let {
      return it
    }
    error(
      "Could not find $bundledName under ${rustlibDir?.absolutePath ?: toolchainBinDir.absolutePath} or PATH."
    )
  }

  private fun findElfArTool(zigWrapperDir: File): String {
    if (OperatingSystem.current().isMacOsX) {
      val zigAr = zigWrapperDir.resolve("zig-ar")
      if (zigAr.isFile && zigAr.canExecute()) return zigAr.absolutePath
      findOnPath("llvm-ar", "zig-ar")?.let {
        return it
      }
      error(
        "Could not find ELF-capable ar (zig-ar in ${zigWrapperDir.absolutePath} or llvm-ar on PATH)."
      )
    }
    val usrAr = File("/usr/bin/ar")
    if (usrAr.canExecute()) return usrAr.absolutePath
    return findOnPath("llvm-ar", "ar") ?: "ar"
  }

  private fun runChecked(cmd: List<String>, failureContext: String): String {
    val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
    val output = proc.inputStream.bufferedReader().readText()
    val exit = proc.waitFor()
    if (exit != 0) {
      error("$failureContext failed ($exit):\n$output")
    }
    return output
  }

  /**
   * Relinks a Linux Rust staticlib archive with `rust-lld -flavor gnu -r --gc-sections -u ...` and
   * localizes non-UniFFI symbols via `rust-objcopy --keep-global-symbols --strip-debug` so multiple
   * `krypto-*` modules link together cleanly without Rust `std`/`compiler_builtins` collisions.
   */
  fun localizeIfPresent(
    archive: File,
    rustTarget: String,
    crateIdent: String,
    toolchainBinDir: File,
    zigWrapperDir: File,
  ) {
    if (!archive.isFile || rustTarget !in linuxTargets) {
      return
    }

    val nmTool = findNmTool()
    val nmOut =
      runChecked(
        listOf(nmTool, "-g", "--defined-only", archive.absolutePath),
        "nm on ${archive.absolutePath}",
      )

    val symRegex =
      Regex("""^[0-9a-fA-F]+\s+[TDRB]\s+((?:uniffi|ffi)_${Regex.escape(crateIdent)}_.+)$""")
    val exportedSymbols =
      nmOut
        .lineSequence()
        .mapNotNull { line -> symRegex.matchEntire(line.trim())?.groupValues?.get(1) }
        .distinct()
        .sorted()
        .toList()

    if (exportedSymbols.isEmpty()) {
      error(
        "No UniFFI C ABI symbols matching (uniffi|ffi)_${crateIdent}_ found in ${archive.absolutePath}"
      )
    }

    val lldTool = findRustTool(toolchainBinDir, "rust-lld", "ld.lld", "lld")
    val objcopyTool = findRustTool(toolchainBinDir, "rust-objcopy", "rust-objcopy", "llvm-objcopy")
    val arTool = findElfArTool(zigWrapperDir)

    val tmpDir = Files.createTempDirectory("krypto-linux-localize-${crateIdent}").toFile()
    try {
      val symsFile = tmpDir.resolve("exported_symbols.txt")
      symsFile.writeText(exportedSymbols.joinToString("\n", postfix = "\n"))

      val mergedObj = tmpDir.resolve("${crateIdent}_merged.o")
      val lldCmd =
        mutableListOf(
          lldTool,
          "-flavor",
          "gnu",
          "-r",
          "--gc-sections",
        )
      for (sym in exportedSymbols) {
        lldCmd.add("-u")
        lldCmd.add(sym)
      }
      lldCmd.add(archive.absolutePath)
      lldCmd.add("-o")
      lldCmd.add(mergedObj.absolutePath)
      runChecked(lldCmd, "rust-lld -r for ${archive.absolutePath}")

      val cleanObj = tmpDir.resolve("${crateIdent}_clean.o")
      runChecked(
        listOf(
          objcopyTool,
          "--keep-global-symbols=${symsFile.absolutePath}",
          "--strip-debug",
          mergedObj.absolutePath,
          cleanObj.absolutePath,
        ),
        "rust-objcopy for ${mergedObj.absolutePath}",
      )

      val tmpArchive = tmpDir.resolve(archive.name)
      runChecked(
        listOf(arTool, "rcs", tmpArchive.absolutePath, cleanObj.absolutePath),
        "ar rcs for ${tmpArchive.absolutePath}",
      )

      Files.move(tmpArchive.toPath(), archive.toPath(), StandardCopyOption.REPLACE_EXISTING)
    } finally {
      tmpDir.deleteRecursively()
    }
  }
}
