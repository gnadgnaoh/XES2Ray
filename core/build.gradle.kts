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
    // Plans that the tests of the daemon run with. UPDATE_PLANS=1 writes them anew.
    val plans = rootProject.layout.projectDirectory.dir("daemon/tests/plans")
    inputs.dir(plans).withPathSensitivity(PathSensitivity.NONE)
    environment("PLANS", plans.asFile.path)
    inputs.property("updatePlans", providers.environmentVariable("UPDATE_PLANS").orElse(""))
}
