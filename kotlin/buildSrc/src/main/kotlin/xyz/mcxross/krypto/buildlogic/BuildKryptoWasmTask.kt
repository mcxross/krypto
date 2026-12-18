package xyz.mcxross.krypto.buildlogic

import java.io.File
import java.nio.file.Files
import java.util.Base64
import org.gradle.api.DefaultTask
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction

abstract class BuildKryptoWasmTask : DefaultTask() {
  @get:Input abstract val wasmCrateName: Property<String>

  @get:Input abstract val packageName: Property<String>

  @get:Input abstract val exportsInterfaceName: Property<String>

  @get:InputFile
  @get:PathSensitive(PathSensitivity.NONE)
  abstract val cargoExecutable: RegularFileProperty

  @get:Internal abstract val workspaceDir: DirectoryProperty

  @get:Internal abstract val zigWrapperDir: DirectoryProperty

  @get:OutputDirectory abstract val outputDir: DirectoryProperty

  private fun buildToolPath(): String {
    val home = System.getProperty("user.home")
    val extra =
      listOfNotNull(
        zigWrapperDir.asFile.get().absolutePath,
        cargoExecutable.asFile.get().parentFile?.absolutePath,
        "$home/.cargo/bin",
        "/opt/homebrew/bin",
        "/usr/local/bin",
        System.getenv("PATH"),
      )
    return extra.joinToString(File.pathSeparator)
  }

  private fun findExecutable(name: String, path: String): String? {
    for (dir in path.split(File.pathSeparator).filter { it.isNotBlank() }) {
      val candidate = File(dir, name)
      if (candidate.isFile && candidate.canExecute()) return candidate.absolutePath
    }
    return null
  }

  private fun runCommand(
    cmd: List<String>,
    workDir: File,
    envUpdates: Map<String, String>,
    label: String,
  ) {
    val pb = ProcessBuilder(cmd).directory(workDir).redirectErrorStream(true)
    pb.environment().putAll(envUpdates)
    val proc = pb.start()
    val output = proc.inputStream.bufferedReader().readText()
    val exit = proc.waitFor()
    if (exit != 0) {
      error("$label failed (exit $exit):\n$output")
    }
  }

  private fun compactAndWrapGlueJs(rawJs: String): String {
    val exportedNames = mutableListOf<String>()
    val exportDeclRegex =
      Regex("""(?m)^export\s+(?:async\s+)?(?:function|class)\s+([A-Za-z0-9_]+)""")
    for (match in exportDeclRegex.findAll(rawJs)) {
      exportedNames += match.groupValues[1]
    }
    if (exportedNames.isEmpty()) {
      error("No exported symbols found in wasm-bindgen JS glue")
    }

    // Remove JSDoc comment blocks and unused async fetch/init helpers, strip `export` modifiers,
    // and neutralize `import.meta.url` so the glue runs in both ESM and CommonJS/Worker contexts.
    var body =
      rawJs
        .replace(Regex("""/\*\*[\s\S]*?\*/\s*"""), "")
        .replace(Regex("""(?m)^export\s+\{[^}]*\};?\s*$"""), "")
        .replace(Regex("""(?m)^export\s+"""), "")
        .replace("import.meta.url", "\"\"")

    val asyncMarker = "\nasync function __wbg_load("
    val initSyncMarker = "\nfunction initSync("
    val asyncStart = body.indexOf(asyncMarker)
    val initSyncStart = body.indexOf(initSyncMarker)
    if (asyncStart != -1 && initSyncStart > asyncStart) {
      body = body.substring(0, asyncStart) + body.substring(initSyncStart)
    }

    val initOnceTail = body.indexOf("\nlet __wbg_init_promise;")
    if (initOnceTail != -1) {
      body = body.substring(0, initOnceTail)
    }

    body =
      body
        .lineSequence()
        .map { it.trim() }
        .filter { it.isNotEmpty() && !it.startsWith("//") }
        .joinToString("\n")

    val returnStmt = "return { ${exportedNames.joinToString(", ") { "$it: $it" }} };"
    val decodeBytes =
      """var __bytes = (typeof Buffer === "function") ? new Uint8Array(Buffer.from(wasmB64, "base64")) : (function(s) { var b = new Uint8Array(s.length); for (var i = 0; i < s.length; i++) b[i] = s.charCodeAt(i); return b; })(atob(wasmB64));"""
    return "(function(wasmB64) {\n$body\n$decodeBytes\ninitSync({ module: __bytes });\n$returnStmt\n})"
  }

  private fun braceDeltaOutsideQuotes(line: String): Int {
    var delta = 0
    var inSingle = false
    var inDouble = false
    var escaped = false
    for (ch in line) {
      if (escaped) {
        escaped = false
        continue
      }
      if (ch == '\\' && (inSingle || inDouble)) {
        escaped = true
        continue
      }
      when (ch) {
        '\'' -> if (!inDouble) inSingle = !inSingle
        '"' -> if (!inSingle) inDouble = !inDouble
        '{' -> if (!inSingle && !inDouble) delta++
        '}' -> if (!inSingle && !inDouble) delta--
      }
    }
    return delta
  }

  private fun lowerWasmBindgenGlueToEs5(js: String): String {
    val lines = js.lines()
    val out = StringBuilder(js.length)
    val classRegex = Regex("""^class\s+([A-Za-z0-9_$]+)\s*\{$""")
    val methodRegex = Regex("""^(static\s+)?([A-Za-z0-9_$]+)\s*\(([^)]*)\)\s*\{$""")

    var i = 0
    while (i < lines.size) {
      val line = lines[i]
      val classMatch = classRegex.matchEntire(line)
      if (classMatch != null) {
        val className = classMatch.groupValues[1]
        out.append("function ").append(className).append("() {}\n")
        i++
        while (i < lines.size) {
          val classLine = lines[i]
          if (classLine == "}") {
            i++
            break
          }
          val methodMatch =
            methodRegex.matchEntire(classLine)
              ?: error("Unexpected line inside ES6 class $className: $classLine")
          val isStatic = methodMatch.groupValues[1].isNotEmpty()
          val methodName = methodMatch.groupValues[2]
          val params = methodMatch.groupValues[3]
          val target =
            if (isStatic) "$className.$methodName" else "$className.prototype.$methodName"
          out.append(target).append(" = function(").append(params).append(") {\n")
          var depth = 1
          i++
          while (i < lines.size && depth > 0) {
            val bodyLine = lines[i]
            depth += braceDeltaOutsideQuotes(bodyLine)
            if (depth == 0 && bodyLine == "}") {
              out.append("};\n")
            } else {
              out.append(bodyLine).append('\n')
            }
            i++
          }
          if (depth != 0) {
            error("Unterminated method $target in class $className")
          }
        }
      } else {
        out.append(line).append('\n')
        i++
      }
    }

    return out
      .toString()
      .trimEnd('\n')
      .replace("({module} = module)", "module = module.module;")
      .replace("() => {}", "function() {}")
      .replace(
        Regex(
          """new\s+FinalizationRegistry\(([A-Za-z0-9_$]+)\s*=>\s*(wasm\.[A-Za-z0-9_$]+\([^)]*\))\)"""
        ),
        "new FinalizationRegistry(function($1) { return $2; })",
      )
      .replace("if (Symbol.dispose)", "if (typeof Symbol !== \"undefined\" && Symbol.dispose)")
      .replace(Regex("""(?m)^(?:const|let)\s+"""), "var ")
      .replace(Regex("""\bfor\s*\(\s*(?:const|let)\s+"""), "for (var ")
  }

  private fun escapeKotlinStringLiteral(value: String): String {
    val sb = StringBuilder(value.length + value.length / 8)
    for (ch in value) {
      when (ch) {
        '\\' -> sb.append("\\\\")
        '"' -> sb.append("\\\"")
        '$' -> sb.append("\\$")
        '\n' -> sb.append("\\n")
        '\r' -> sb.append("\\r")
        '\t' -> sb.append("\\t")
        else -> sb.append(ch)
      }
    }
    return sb.toString()
  }

  private fun generateCommonRuntime(
    pkg: String,
    exportsIface: String,
    wasmBase64: String,
  ): String {
    val chunks = wasmBase64.chunked(16_384)
    val chunksLiteral = chunks.joinToString(",\n      ") { chunk -> "\"$chunk\"" }

    return """
      |// Generated by BuildKryptoWasmTask. Do not edit.
      |@file:Suppress("OPT_IN_USAGE")
      |
      |package $pkg
      |
      |import kotlin.js.ExperimentalWasmJsInterop
      |import kotlin.js.JsAny
      |import kotlin.js.JsName
      |
      |@OptIn(ExperimentalWasmJsInterop::class)
      |@JsName("Uint8Array")
      |internal external class JsUint8Array : JsAny {
      |  val length: Int
      |}
      |
      |internal expect fun ByteArray.toJsUint8Array(): JsUint8Array
      |
      |internal expect fun JsUint8Array.toKotlinByteArray(): ByteArray
      |
      |internal expect fun extractJsErrorMessage(error: Throwable): String
      |
      |internal expect fun initKryptoWasmExports(wasmB64: String): $exportsIface
      |
      |internal object KryptoWasmBytes {
      |  private val chunks: List<String> = listOf(
      |      $chunksLiteral
      |  )
      |
      |  fun base64(): String {
      |    val sb = StringBuilder(chunks.sumOf { it.length })
      |    for (chunk in chunks) sb.append(chunk)
      |    return sb.toString()
      |  }
      |}
      |
      |internal val kryptoWasmExports: $exportsIface by lazy {
      |  initKryptoWasmExports(KryptoWasmBytes.base64())
      |}
      |
      |internal class WasmByteWriter(initialCapacity: Int = 64) {
      |  private var buf = ByteArray(initialCapacity)
      |  private var pos = 0
      |
      |  private fun ensureCapacity(extra: Int) {
      |    val needed = pos + extra
      |    if (needed <= buf.size) return
      |    var newCap = buf.size.coerceAtLeast(16)
      |    while (newCap < needed) newCap *= 2
      |    buf = buf.copyOf(newCap)
      |  }
      |
      |  fun writeU8(value: Int) {
      |    ensureCapacity(1)
      |    buf[pos++] = value.toByte()
      |  }
      |
      |  fun writeBool(value: Boolean) {
      |    writeU8(if (value) 1 else 0)
      |  }
      |
      |  fun writeU32(value: UInt) {
      |    val v = value.toInt()
      |    ensureCapacity(4)
      |    buf[pos++] = (v and 0xff).toByte()
      |    buf[pos++] = ((v ushr 8) and 0xff).toByte()
      |    buf[pos++] = ((v ushr 16) and 0xff).toByte()
      |    buf[pos++] = ((v ushr 24) and 0xff).toByte()
      |  }
      |
      |  fun writeU64(value: ULong) {
      |    val v = value.toLong()
      |    ensureCapacity(8)
      |    for (shift in 0 until 64 step 8) {
      |      buf[pos++] = ((v ushr shift) and 0xffL).toByte()
      |    }
      |  }
      |
      |  fun writeBytes(bytes: ByteArray) {
      |    writeU32(bytes.size.toUInt())
      |    ensureCapacity(bytes.size)
      |    bytes.copyInto(buf, pos)
      |    pos += bytes.size
      |  }
      |
      |  fun writeString(value: String) {
      |    writeBytes(value.encodeToByteArray())
      |  }
      |
      |  fun writeOptBytes(value: ByteArray?) {
      |    if (value == null) {
      |      writeU8(0)
      |    } else {
      |      writeU8(1)
      |      writeBytes(value)
      |    }
      |  }
      |
      |  fun writeOptU32(value: UInt?) {
      |    if (value == null) {
      |      writeU8(0)
      |    } else {
      |      writeU8(1)
      |      writeU32(value)
      |    }
      |  }
      |
      |  fun writeVecBytes(items: List<ByteArray>) {
      |    writeU32(items.size.toUInt())
      |    for (item in items) writeBytes(item)
      |  }
      |
      |  fun writeVecVecBytes(items: List<List<ByteArray>>) {
      |    writeU32(items.size.toUInt())
      |    for (group in items) writeVecBytes(group)
      |  }
      |
      |  fun writeVecString(items: List<String>) {
      |    writeU32(items.size.toUInt())
      |    for (item in items) writeString(item)
      |  }
      |
      |  fun writeVecU32(items: List<UInt>) {
      |    writeU32(items.size.toUInt())
      |    for (item in items) writeU32(item)
      |  }
      |
      |  fun writeVecU64(items: List<ULong>) {
      |    writeU32(items.size.toUInt())
      |    for (item in items) writeU64(item)
      |  }
      |
      |  fun toByteArray(): ByteArray = buf.copyOf(pos)
      |
      |  fun toJsUint8Array(): JsUint8Array = toByteArray().toJsUint8Array()
      |}
      |
      |internal class WasmByteReader(private val data: ByteArray) {
      |  private var pos = 0
      |
      |  fun readU8(): UByte {
      |    val v = data[pos++].toUByte()
      |    return v
      |  }
      |
      |  fun readU32(): UInt {
      |    val b0 = data[pos++].toInt() and 0xff
      |    val b1 = data[pos++].toInt() and 0xff
      |    val b2 = data[pos++].toInt() and 0xff
      |    val b3 = data[pos++].toInt() and 0xff
      |    return (b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24)).toUInt()
      |  }
      |
      |  fun readU64(): ULong {
      |    var res = 0L
      |    for (shift in 0 until 64 step 8) {
      |      res = res or ((data[pos++].toLong() and 0xffL) shl shift)
      |    }
      |    return res.toULong()
      |  }
      |
      |  fun readBytes(): ByteArray {
      |    val len = readU32().toInt()
      |    val out = data.copyOfRange(pos, pos + len)
      |    pos += len
      |    return out
      |  }
      |
      |  fun readString(): String = readBytes().decodeToString()
      |
      |  fun readOptU32(): UInt? {
      |    return when (readU8().toInt()) {
      |      0 -> null
      |      1 -> readU32()
      |      else -> error("Invalid optional tag")
      |    }
      |  }
      |
      |  fun readVecBytes(): List<ByteArray> {
      |    val count = readU32().toInt()
      |    return List(count) { readBytes() }
      |  }
      |}
      |"""
      .trimMargin()
  }

  private fun generateWasmJsRuntime(
    pkg: String,
    exportsIface: String,
    glueIifeExpr: String,
  ): String {
    val escapedGlue = escapeKotlinStringLiteral("($glueIifeExpr)(wasmB64)")
    return """
      |// Generated by BuildKryptoWasmTask. Do not edit.
      |@file:Suppress("OPT_IN_USAGE")
      |
      |package $pkg
      |
      |import kotlin.js.ExperimentalWasmJsInterop
      |import kotlin.js.JsException
      |
      |private fun jsNewUint8Array(len: Int): JsUint8Array = js("new Uint8Array(len)")
      |
      |private fun jsGetByte(arr: JsUint8Array, index: Int): Int = js("arr[index]")
      |
      |private fun jsSetByte(arr: JsUint8Array, index: Int, value: Int): Unit = js("arr[index] = value")
      |
      |internal actual fun ByteArray.toJsUint8Array(): JsUint8Array {
      |  val out = jsNewUint8Array(size)
      |  for (i in indices) {
      |    jsSetByte(out, i, this[i].toInt() and 0xff)
      |  }
      |  return out
      |}
      |
      |internal actual fun JsUint8Array.toKotlinByteArray(): ByteArray {
      |  val len = length
      |  val out = ByteArray(len)
      |  for (i in 0 until len) {
      |    out[i] = jsGetByte(this, i).toByte()
      |  }
      |  return out
      |}
      |
      |internal actual fun extractJsErrorMessage(error: Throwable): String {
      |  return (error as? JsException)?.message ?: error.message ?: error.toString()
      |}
      |
      |internal actual fun initKryptoWasmExports(wasmB64: String): $exportsIface =
      |  js("$escapedGlue")
      |"""
      .trimMargin()
  }

  private fun generateJsRuntime(
    pkg: String,
    exportsIface: String,
    glueIifeExpr: String,
  ): String {
    val es5Factory = lowerWasmBindgenGlueToEs5(glueIifeExpr)
    val escapedFactory = escapeKotlinStringLiteral(es5Factory)
    return """
      |// Generated by BuildKryptoWasmTask. Do not edit.
      |@file:Suppress("OPT_IN_USAGE")
      |
      |package $pkg
      |
      |import org.khronos.webgl.Int8Array
      |import org.khronos.webgl.Uint8Array
      |
      |internal actual fun ByteArray.toJsUint8Array(): JsUint8Array {
      |  val out = Uint8Array(size)
      |  Int8Array(out.buffer, out.byteOffset, out.byteLength).set(unsafeCast<Int8Array>())
      |  return out.unsafeCast<JsUint8Array>()
      |}
      |
      |internal actual fun JsUint8Array.toKotlinByteArray(): ByteArray {
      |  val u8 = unsafeCast<Uint8Array>()
      |  val copy = Int8Array(u8.length)
      |  copy.set(Int8Array(u8.buffer, u8.byteOffset, u8.byteLength))
      |  return copy.unsafeCast<ByteArray>()
      |}
      |
      |internal actual fun extractJsErrorMessage(error: Throwable): String {
      |  return error.message ?: error.toString()
      |}
      |
      |internal actual fun initKryptoWasmExports(wasmB64: String): $exportsIface {
      |  val factory = js("$escapedFactory").unsafeCast<(String) -> $exportsIface>()
      |  return factory(wasmB64)
      |}
      |"""
      .trimMargin()
  }

  @TaskAction
  fun buildWasm() {
    val crate = wasmCrateName.get()
    val crateIdent = crate.replace('-', '_')
    val pkg = packageName.get()
    val pkgPath = pkg.replace('.', '/')
    val exportsIface = exportsInterfaceName.get()
    val ws = workspaceDir.asFile.get()
    val path = buildToolPath()

    val cargoEnv =
      mutableMapOf(
        "PATH" to path,
        "CC_wasm32_unknown_unknown" to "zig-cc-wasm32-unknown-unknown",
        "CXX_wasm32_unknown_unknown" to "zig-cc-wasm32-unknown-unknown",
        "AR_wasm32_unknown_unknown" to "zig-ar",
        "RANLIB_wasm32_unknown_unknown" to "zig-ranlib",
        "CC_wasm32-unknown-unknown" to "zig-cc-wasm32-unknown-unknown",
        "CXX_wasm32-unknown-unknown" to "zig-cc-wasm32-unknown-unknown",
        "AR_wasm32-unknown-unknown" to "zig-ar",
        "RANLIB_wasm32-unknown-unknown" to "zig-ranlib",
      )
    System.getenv("SSL_CERT_FILE")
      ?.takeIf { it.isNotBlank() }
      ?.let { cert ->
        cargoEnv["CARGO_HTTP_CAINFO"] = cert
      }

    runCommand(
      listOf(
        cargoExecutable.asFile.get().absolutePath,
        "build",
        "--release",
        "--target",
        "wasm32-unknown-unknown",
        "-p",
        crate,
      ),
      ws,
      cargoEnv,
      "cargo build wasm32 for $crate",
    )

    val rawWasm = ws.resolve("target/wasm32-unknown-unknown/release/$crateIdent.wasm")
    if (!rawWasm.isFile) {
      error("Expected WASM output not found at ${rawWasm.absolutePath}")
    }

    val wasmBindgen =
      findExecutable("wasm-bindgen", path)
        ?: error("wasm-bindgen not found on PATH ($path). Install wasm-bindgen-cli 0.2.130.")

    val tmpDir = Files.createTempDirectory("krypto-wasm-$crateIdent").toFile()
    try {
      runCommand(
        listOf(
          wasmBindgen,
          "--target",
          "web",
          "--no-typescript",
          "--out-dir",
          tmpDir.absolutePath,
          rawWasm.absolutePath,
        ),
        ws,
        mapOf("PATH" to path),
        "wasm-bindgen for $crate",
      )

      val bgWasm = tmpDir.resolve("${crateIdent}_bg.wasm")
      val glueJs = tmpDir.resolve("${crateIdent}.js")
      if (!bgWasm.isFile || !glueJs.isFile) {
        error("wasm-bindgen outputs missing under ${tmpDir.absolutePath}")
      }

      findExecutable("wasm-opt", path)?.let { wasmOpt ->
        runCommand(
          listOf(wasmOpt, "-Os", "--all-features", bgWasm.absolutePath, "-o", bgWasm.absolutePath),
          ws,
          mapOf("PATH" to path),
          "wasm-opt for $crate",
        )
      }

      val wasmBase64 = Base64.getEncoder().encodeToString(bgWasm.readBytes())
      val glueIifeExpr = compactAndWrapGlueJs(glueJs.readText())

      val out = outputDir.asFile.get()
      out.deleteRecursively()

      fun writeTargetFile(sourceSet: String, fileName: String, content: String) {
        val dir = out.resolve("$sourceSet/kotlin/$pkgPath")
        dir.mkdirs()
        dir.resolve(fileName).writeText(content)
      }

      writeTargetFile(
        "webMain",
        "KryptoWasmRuntime.kt",
        generateCommonRuntime(pkg, exportsIface, wasmBase64),
      )
      writeTargetFile(
        "wasmJsMain",
        "KryptoWasmRuntime.wasmJs.kt",
        generateWasmJsRuntime(pkg, exportsIface, glueIifeExpr),
      )
      writeTargetFile(
        "jsMain",
        "KryptoWasmRuntime.js.kt",
        generateJsRuntime(pkg, exportsIface, glueIifeExpr),
      )
    } finally {
      tmpDir.deleteRecursively()
    }
  }
}
