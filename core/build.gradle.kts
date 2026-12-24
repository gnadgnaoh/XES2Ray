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
    // Real cores for the checks of configs. Tests that need one are skipped without it.
    for ((property, name) in listOf("xrayBin" to "XRAY_BIN", "coreBin" to "CORE_BIN")) {
        val program = providers.gradleProperty(property).orElse(providers.environmentVariable(name))
        inputs.property(name, program.orElse(""))
        environment(name, program.getOrElse(""))
    }
    // Files that tests compare with, or write anew with UPDATE=1.
    inputs.dir("../daemon/tests/plans").withPathSensitivity(PathSensitivity.NONE)
    inputs.property("update", providers.environmentVariable("UPDATE").orElse(""))
}
