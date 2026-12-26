import java.util.Base64
import java.util.zip.ZipFile

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

fun String.asBuildConfigString(): String =
    "\"" + replace("\\", "\\\\")
        .replace("\"", "\\\"")
        .replace("\n", "\\n")
        .replace("\r", "\\r") + "\""

val releaseBaseUrl = providers.gradleProperty("RELEASE_BASE_URL")
    .orElse(providers.environmentVariable("RELEASE_BASE_URL"))
    .getOrElse("https://api.example.com")
val releaseSpkiPinActive = providers.gradleProperty("SPKI_PIN_ACTIVE")
    .orElse(providers.environmentVariable("SPKI_PIN_ACTIVE"))
    .getOrElse("")
val releaseSpkiPinBackup = providers.gradleProperty("SPKI_PIN_BACKUP")
    .orElse(providers.environmentVariable("SPKI_PIN_BACKUP"))
    .getOrElse("")
val uatBaseUrl = providers.gradleProperty("UAT_BASE_URL")
    .orElse(providers.environmentVariable("UAT_BASE_URL"))
    .getOrElse("https://uat.example.com")
val uatSpkiPinActive = providers.gradleProperty("UAT_SPKI_PIN_ACTIVE")
    .orElse(providers.environmentVariable("UAT_SPKI_PIN_ACTIVE"))
    .getOrElse("")
val uatSpkiPinBackup = providers.gradleProperty("UAT_SPKI_PIN_BACKUP")
    .orElse(providers.environmentVariable("UAT_SPKI_PIN_BACKUP"))
    .getOrElse("")

fun validateReleaseSpkiPin(name: String, pin: String) {
    require(pin.startsWith("sha256/")) { "$name must use sha256/<base64> format" }
    val encoded = pin.removePrefix("sha256/")
    val decoded = try {
        Base64.getDecoder().decode(encoded)
    } catch (exception: IllegalArgumentException) {
        throw IllegalArgumentException("$name must contain valid Base64 data", exception)
    }
    require(decoded.size == 32) { "$name must decode to 32 bytes" }
}

val validateReleasePinning = tasks.register("validateReleasePinning") {
    doLast {
        require(releaseSpkiPinActive.isNotBlank()) {
            "Release builds require SPKI_PIN_ACTIVE; set the Gradle property or environment variable"
        }
        validateReleaseSpkiPin("SPKI_PIN_ACTIVE", releaseSpkiPinActive.trim())
        if (releaseSpkiPinBackup.isNotBlank()) {
            validateReleaseSpkiPin("SPKI_PIN_BACKUP", releaseSpkiPinBackup.trim())
        }
    }
}

val validateUatPinning = tasks.register("validateUatPinning") {
    doLast {
        require(uatSpkiPinActive.isNotBlank()) {
            "UAT builds require UAT_SPKI_PIN_ACTIVE; set the Gradle property or environment variable"
        }
        validateReleaseSpkiPin("UAT_SPKI_PIN_ACTIVE", uatSpkiPinActive.trim())
        if (uatSpkiPinBackup.isNotBlank()) {
            validateReleaseSpkiPin("UAT_SPKI_PIN_BACKUP", uatSpkiPinBackup.trim())
        }
    }
}

android {
    namespace = "com.example.ordermtls"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "com.example.ordermtls"
        minSdk = 29
        targetSdk = 37
        versionCode = 1
        versionName = "1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        debug {
            buildConfigField("String", "BASE_URL", "\"https://127.0.0.1:8445\"")
            buildConfigField("boolean", "ENABLE_DEBUG_MTLS_TEST_UI", "true")
            buildConfigField("boolean", "PINNING_REQUIRED", "false")
            buildConfigField("String", "SPKI_PIN_ACTIVE", "\"\"")
            buildConfigField("String", "SPKI_PIN_BACKUP", "\"\"")
        }
        release {
            buildConfigField("String", "BASE_URL", releaseBaseUrl.asBuildConfigString())
            buildConfigField("boolean", "ENABLE_DEBUG_MTLS_TEST_UI", "false")
            buildConfigField("boolean", "PINNING_REQUIRED", "true")
            buildConfigField("String", "SPKI_PIN_ACTIVE", releaseSpkiPinActive.asBuildConfigString())
            buildConfigField("String", "SPKI_PIN_BACKUP", releaseSpkiPinBackup.asBuildConfigString())
            optimization {
                enable = true
                packageScope = setOf("androidx.**", "kotlin.**", "kotlinx.**")
            }
        }
        create("uat") {
            initWith(getByName("release"))
            applicationIdSuffix = ".uat"
            versionNameSuffix = "-uat"
            buildConfigField("String", "BASE_URL", uatBaseUrl.asBuildConfigString())
            buildConfigField("boolean", "ENABLE_DEBUG_MTLS_TEST_UI", "false")
            buildConfigField("boolean", "PINNING_REQUIRED", "true")
            buildConfigField("String", "SPKI_PIN_ACTIVE", uatSpkiPinActive.asBuildConfigString())
            buildConfigField("String", "SPKI_PIN_BACKUP", uatSpkiPinBackup.asBuildConfigString())
            matchingFallbacks += listOf("release")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
}

fun verifyCertificateAssets(variant: String) {
    val variantApks = layout.buildDirectory.dir("outputs/apk/$variant").get().asFile
            .walkTopDown()
            .filter { it.isFile && it.extension == "apk" }
            .toList()
    check(variantApks.isNotEmpty()) {
        "No ${variant.replaceFirstChar(Char::uppercase)} APK was produced for certificate asset verification"
    }

    variantApks.forEach { apk ->
        ZipFile(apk).use { zip ->
            val entries = zip.entries().asSequence().toList()
            val prohibitedAssets = entries
                .map { it.name }
                .filter { path ->
                    path.endsWith(".p12", ignoreCase = true) ||
                        path.endsWith(".pfx", ignoreCase = true) ||
                        path.endsWith(".pem", ignoreCase = true) ||
                        path.endsWith(".key", ignoreCase = true) ||
                        path.endsWith(".crt", ignoreCase = true)
                }
                .toList()
            check(prohibitedAssets.isEmpty()) {
                "${variant.replaceFirstChar(Char::uppercase)} APK ${apk.name} contains prohibited " +
                    "certificate/private-key assets: ${prohibitedAssets.joinToString()}"
            }
            val prohibitedContent = entries
                .filterNot { it.isDirectory }
                .any { entry ->
                    val content = zip.getInputStream(entry).use {
                        String(it.readBytes(), Charsets.ISO_8859_1)
                    }
                    listOf(
                        "-----BEGIN PRIVATE KEY-----",
                        "-----BEGIN RSA PRIVATE KEY-----",
                        "test-password",
                        "temporary-test-only",
                        "local-p12-secret",
                    ).any(content::contains)
                }
            check(!prohibitedContent) {
                "${variant.replaceFirstChar(Char::uppercase)} APK ${apk.name} " +
                    "contains private-key material or test credentials"
            }
        }
    }
}

val verifyReleaseCertificateAssets = tasks.register("verifyReleaseCertificateAssets") {
    dependsOn("packageRelease", "minifyReleaseWithR8")
    doLast { verifyCertificateAssets("release") }
}

val verifyUatCertificateAssets = tasks.register("verifyUatCertificateAssets") {
    dependsOn("packageUat", "minifyUatWithR8")
    doLast { verifyCertificateAssets("uat") }
}

tasks.configureEach {
    if (name == "preReleaseBuild") {
        dependsOn(validateReleasePinning)
    }
    if (name == "preUatBuild") {
        dependsOn(validateUatPinning)
    }
    if (name == "assembleRelease") {
        finalizedBy(verifyReleaseCertificateAssets)
    }
    if (name == "assembleUat") {
        finalizedBy(verifyUatCertificateAssets)
    }
}

dependencies {
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.okhttp)
    implementation(libs.retrofit)
    implementation(libs.retrofit.gson)
    implementation(libs.gson)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.java.jwt)
    testImplementation(libs.junit)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.junit)
    debugImplementation(libs.androidx.compose.ui.test.manifest)
    debugImplementation(libs.androidx.compose.ui.tooling)
}