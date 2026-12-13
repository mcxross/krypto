package xyz.mcxross.crypto.buildlogic

import javax.inject.Inject
import org.gradle.api.DefaultTask
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.FileSystemOperations
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.MapProperty
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.TaskAction

abstract class PrepareJvmNativeResourcesTask : DefaultTask() {
  @get:Input abstract val targets: ListProperty<String>

  @get:Input abstract val resourceDirs: MapProperty<String, String>

  @get:Input abstract val libNames: MapProperty<String, String>

  @get:Internal abstract val workspaceTargetDir: DirectoryProperty

  @get:OutputDirectory abstract val outputDir: DirectoryProperty

  @get:Inject abstract val fs: FileSystemOperations

  @TaskAction
  fun copyResources() {
    val selected = targets.get().toSet()
    val dirs = resourceDirs.get()
    val libs = libNames.get()
    val targetRoot = workspaceTargetDir.asFile.get()
    fs.delete { delete(outputDir) }
    selected.forEach { target ->
      val resourceDir = dirs[target] ?: return@forEach
      val libName = libs[target] ?: return@forEach
      val libFile = targetRoot.resolve("$target/release/$libName")
      if (!libFile.exists()) {
        error("Expected native library at ${libFile.absolutePath} for JVM target $target")
      }
      fs.copy {
        from(libFile)
        into(outputDir.dir(resourceDir))
      }
    }
  }
}
