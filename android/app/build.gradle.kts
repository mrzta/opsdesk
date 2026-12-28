import java.util.Properties
import javax.inject.Inject

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val version = providers.gradleProperty("opsdesk.version").get()

// The signing key stays outside the repository. Without it the release APK is left unsigned.
val signingFile = file(
    System.getenv("OPSDESK_ANDROID_SIGNING")
        ?: "${System.getProperty("user.home")}/.opsdesk-android/signing.properties",
)
val signing = Properties().apply { if (signingFile.exists()) signingFile.inputStream().use { load(it) } }

android {
    namespace = "uk.devops.opsdesk"
    compileSdk { version = release(37) { minorApiLevel = 2 } }

    defaultConfig {
        applicationId = "uk.devops.opsdesk"
        minSdk = 26
        // Not 37 yet: from there Android asks for a permission to reach addresses on the home network.
        targetSdk = 36
        versionName = version
        for (name in listOf("releaseServer", "releaseRepo")) {
            val field = name.replace(Regex("[A-Z]")) { "_" + it.value }.uppercase()
            buildConfigField("String", field, "\"${providers.gradleProperty("opsdesk.$name").get()}\"")
        }
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") } // WireGuard is native code: today's phones, and the emulator
        versionCode = version.split(".").map { it.toInt() }.let { (a, b, c) -> a * 1_000_000 + b * 1_000 + c }
    }
    signingConfigs {
        if (signing.isNotEmpty()) {
            create("release") {
                storeFile = signingFile.resolveSibling(signing.getProperty("storeFile"))
                storePassword = signing.getProperty("storePassword")
                keyAlias = signing.getProperty("keyAlias")
                keyPassword = signing.getProperty("storePassword")
            }
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.findByName("release")
        }
    }
    compileOptions { isCoreLibraryDesugaringEnabled = true } // asked for by the WireGuard library
    buildFeatures {
        compose = true
        buildConfig = true
    }
    lint {
        // Library and SDK versions are raised on purpose, not because a newer one came out.
        disable += setOf("GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion", "OldTargetApi")
        warningsAsErrors = true
    }
}

/** Packs the Windows app's screens (frontend/desktop) as assets/desktop. */
abstract class PackScreens : DefaultTask() {
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val built: DirectoryProperty

    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val placeholder: DirectoryProperty

    @get:Input
    abstract val needed: Property<Boolean>

    @get:OutputDirectory
    abstract val output: DirectoryProperty

    @get:Inject
    abstract val disk: FileSystemOperations

    @TaskAction
    fun pack() {
        val there = built.file("index.html").get().asFile.length() > 0
        if (!there && needed.get()) {
            throw GradleException(
                "The app's screens are not built, so a release would be empty. " +
                    "Run `npm ci && npm run build:desktop` in frontend/ first, then build again.",
            )
        }
        disk.sync {
            from(if (there) built else placeholder)
            exclude(".keep")
            into(output.dir("desktop"))
        }
    }
}

androidComponents {
    onVariants { variant ->
        val pack = tasks.register<PackScreens>("pack${variant.name.replaceFirstChar { it.uppercase() }}Screens") {
            val page = rootProject.layout.projectDirectory.dir("../desktop/internal/desk/page")
            built = page.dir("dist")
            placeholder = page.dir("dist-placeholder")
            needed = variant.buildType == "release"
        }
        variant.sources.assets?.addGeneratedSourceDirectory(pack, PackScreens::output)
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2026.12.00"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.core:core-ktx:1.20.0")
    implementation("androidx.webkit:webkit:1.18.0")
    implementation("androidx.activity:activity-compose:1.13.1")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.11.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.11.1")

    implementation("com.wireguard.android:tunnel:1.0.20260102")
    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.5")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20261213") // Android's own copy is only a stub in unit tests
    testImplementation("com.squareup.okhttp3:mockwebserver:5.5.1")
    testImplementation("com.squareup.okhttp3:okhttp-tls:5.5.1")
}
