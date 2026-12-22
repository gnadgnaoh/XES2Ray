plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
}

kotlin {
    jvmToolchain(21)
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
        allWarningsAsErrors = true
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

dependencies {
    api(libs.kotlinx.serialization.json)
    testImplementation(libs.junit)
}

tasks.test {
    // Real Xray binary for the "xray run -test" checks; the tests are skipped without it.
    val xray = providers.gradleProperty("xrayBin").orElse(providers.environmentVariable("XRAY_BIN"))
    inputs.property("xray", xray.orElse(""))
    environment("XRAY_BIN", xray.getOrElse(""))
    // Files that tests compare with, or write anew with UPDATE=1.
    inputs.dir("../daemon/tests/plans").withPathSensitivity(PathSensitivity.NONE)
    inputs.property("update", providers.environmentVariable("UPDATE").orElse(""))
}
