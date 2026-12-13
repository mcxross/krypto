package xyz.mcxross.crypto.buildlogic

import com.vanniktech.maven.publish.MavenPublishBaseExtension
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.kotlin.dsl.configure

class KryptoPublishPlugin : Plugin<Project> {
  override fun apply(target: Project) {
    target.pluginManager.apply("com.vanniktech.maven.publish")

    val enableSigning =
      target.providers.gradleProperty("enableSigning").orNull?.toBooleanStrictOrNull() ?: true

    target.extensions.configure<MavenPublishBaseExtension> {
      coordinates(
        target.group.toString(),
        target.name,
        target.version.toString(),
      )

      pom {
        name.set(target.name)
        description.set("Kotlin Multiplatform cryptography bindings (${target.name}) via Gobley UniFFI")
        inceptionYear.set("2026")
        url.set("https://github.com/mcxross/mcxross-crypto")

        licenses {
          license {
            name.set("The Apache License, Version 2.0")
            url.set("http://www.apache.org/licenses/LICENSE-2.0.txt")
            distribution.set("http://www.apache.org/licenses/LICENSE-2.0.txt")
          }
        }

        developers {
          developer {
            id.set("mcxross")
            name.set("Mcxross")
            email.set("oss@mcxross.xyz")
          }
        }

        scm {
          url.set("https://github.com/mcxross/mcxross-crypto")
          connection.set("scm:git:ssh://github.com/mcxross/mcxross-crypto.git")
          developerConnection.set("scm:git:ssh://github.com/mcxross/mcxross-crypto.git")
        }
      }

      publishToMavenCentral(automaticRelease = true, validateDeployment = false)

      if (enableSigning) {
        signAllPublications()
      }
    }
  }
}
