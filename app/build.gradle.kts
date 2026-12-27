plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
}

/** The versions of what is not written here. */
val upstream = providers.fileContents(rootProject.layout.projectDirectory.file("versions.env")).asText.get().lines()
    .filter { '=' in it && !it.startsWith("#") }.associate { it.substringBefore('=') to it.substringAfter('=') }

/** The version of our core. */
val core = providers.fileContents(rootProject.layout.projectDirectory.file("xes2ray-core/Cargo.toml")).asText.get().lines()
    .first { it.startsWith("version = ") }.substringAfter('"').substringBefore('"')

android {
    namespace = "io.github.gnadgnaoh.xes2ray"
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }
    ndkVersion = upstream.getValue("NDK_VERSION")

    defaultConfig {
        applicationId = "io.github.gnadgnaoh.xes2ray"
        minSdk = 26
        targetSdk = 37
        versionCode = 10
        versionName = "0.4.1"
        buildConfigField("String", "CORE", "\"$core\"")
        buildConfigField("String", "XRAY", "\"${upstream["XRAY_TAG"]}\"")
        buildConfigField("String", "BPF2SOCKS", "\"${upstream["BPF2SOCKS_TAG"]}\"")
        buildConfigField("String", "HEV", "\"${upstream["HEV_TAG"]}\"")
    }

    // The key is not in the repository. Without it, a release can only be tried out.
    val key = providers.environmentVariable("SIGNING_KEY").orNull
    val ours = key?.let {
        signingConfigs.create("ours") {
            storeFile = file(it)
            storePassword = providers.environmentVariable("SIGNING_PASSWORD").get()
            keyAlias = "xes2ray"
            keyPassword = storePassword
        }
    }

    buildTypes {
        release {
            // To find out what the app uses, its names have to be readable.
            optimization.enable = !providers.gradleProperty("readable").isPresent
            signingConfig = ours ?: signingConfigs.getByName("debug")
        }
    }

    splits.abi {
        isEnable = true
        reset()
        include("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
        isUniversalApk = true
    }

    // Only needed by programs that look at their own classes.
    packaging.resources.excludes += "/kotlin/**"

    packaging.jniLibs {
        // Programs can only be started if Android has unpacked them. They are stripped already.
        useLegacyPackaging = true
        keepDebugSymbols += "**/*.so"
    }

    androidResources {
        localeFilters += listOf("en", "vi")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        buildConfig = true
        compose = true
    }

    lint {
        warningsAsErrors = true
        // Older versions of Android ignore what they do not know.
        disable += listOf("UnusedAttribute", "ModifierParameter")
        // Updates are a decision of their own.
        disable += listOf("GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion", "OldTargetApi")
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
        unitTests.isIncludeAndroidResources = true
    }
}

kotlin {
    compilerOptions {
        allWarningsAsErrors = true
        optIn.addAll("androidx.compose.material3.ExperimentalMaterial3Api", "androidx.compose.material3.ExperimentalMaterial3ExpressiveApi")
    }
}

/** Collects what `native.sh` has built, under names that Android takes for libraries. */
abstract class CollectPrograms @Inject constructor(private val files: FileSystemOperations) : DefaultTask() {
    @get:InputFiles
    abstract val programs: ConfigurableFileCollection

    @get:OutputDirectory
    abstract val output: DirectoryProperty

    @TaskAction
    fun collect() {
        files.sync {
            into(output)
            for (program in programs) from(program) {
                into(program.parentFile.name)
                rename { "lib$it.so" }
            }
        }
    }
}

val collectPrograms = tasks.register<CollectPrograms>("collectPrograms") {
    val names = listOf("xes2ray-core/out/*/xes2ray-core", "xray/out/*/xray", "bpf2socks/out/*/bpf2socks", "hev/out/*/hev", "daemon/out/*/xes2rayd")
    programs.from(fileTree(rootDir) { include(names) }.matching { exclude("*/out/host/*") })
}

androidComponents.onVariants { it.sources.jniLibs?.addGeneratedSourceDirectory(collectPrograms, CollectPrograms::output) }

/** Joins the licences of everything that is in the app, each text once. */
abstract class CollectLicences : DefaultTask() {
    @get:InputFile
    abstract val ours: RegularFileProperty

    @get:InputFile
    abstract val apache: RegularFileProperty

    /** Parts start with `@@` and their name. */
    @get:InputFiles
    abstract val others: ConfigurableFileCollection

    @get:OutputDirectory
    abstract val output: DirectoryProperty

    @TaskAction
    fun collect() {
        val parts = listOf(
            "XES2Ray" to ours.get().asFile.readText(),
            "AndroidX, Jetpack Compose, Kotlin, Material Symbols, ZXing" to apache.get().asFile.readText(),
        ) + others.sorted().flatMap { "\n${it.readText()}".split("\n@@ ").drop(1) }.map { it.substringBefore('\n') to it.substringAfter('\n') }
        val texts = parts.groupBy({ it.second.trim() }, { it.first })
        output.file("licences.txt").get().asFile.writeText(texts.entries.joinToString("\n") { (text, names) -> "@@ ${names.distinct().joinToString()}\n$text\n" })
    }
}

val collectLicences = tasks.register<CollectLicences>("collectLicences") {
    ours = rootProject.layout.projectDirectory.file("LICENSE")
    apache = layout.projectDirectory.file("apache-2.0.txt")
    others.from(fileTree(rootDir) { include("*/out/*/licences.txt") }.matching { exclude("*/out/host/*") })
}

androidComponents.onVariants { it.sources.assets?.addGeneratedSourceDirectory(collectLicences, CollectLicences::output) }

/** An Android for this computer, on which tests draw the screens. */
val simulator = configurations.register("simulator") { isTransitive = false }

tasks.withType<Test>().configureEach {
    val android: FileCollection = files(simulator)
    maxHeapSize = "2g"
    systemProperties("robolectric.offline" to true, "roborazzi.test.record" to true)
    jvmArgumentProviders += CommandLineArgumentProvider { listOf("-Drobolectric.dependency.dir=${android.singleFile.parent}") }
}

dependencies {
    implementation(project(":core"))
    implementation(platform(libs.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.navigation3.runtime)
    implementation(libs.androidx.navigation3.ui)
    implementation(libs.compose.foundation)
    implementation(libs.compose.material3)
    implementation(libs.compose.ui)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.zxing.core)
    testImplementation(platform(libs.compose.bom))
    testImplementation(libs.compose.ui.test.junit4)
    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.robolectric)
    testImplementation(libs.roborazzi)
    testImplementation(libs.roborazzi.compose)
    debugImplementation(libs.compose.ui.test.manifest)
    simulator(libs.robolectric.android)
}
