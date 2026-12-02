plugins {
    alias(libs.plugins.agp.app)
    // Kotlin itself comes from AGP 9's built-in support — applying
    // org.jetbrains.kotlin.android is an error since AGP 9.0. Its *version* is taken from
    // the Kotlin plugin on the buildscript classpath, which the root build pins to the
    // catalog's version (declared there with `apply false`). That matters here: Coil 3.5
    // ships class metadata an older compiler refuses to read.
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.ktfmt)
}

ktfmt { kotlinLangStyle() }

kotlin {
    compilerOptions {
        // Material 3 Expressive has not landed in a stable material3 release; the
        // expressive surface is gated behind these annotations even in 1.5.0-alpha25.
        // Opting in once here beats sprinkling @OptIn through every screen.
        optIn.addAll(
            "androidx.compose.material3.ExperimentalMaterial3Api",
            "androidx.compose.material3.ExperimentalMaterial3ExpressiveApi",
            "androidx.compose.animation.ExperimentalSharedTransitionApi",
            "androidx.compose.foundation.layout.ExperimentalLayoutApi",
        )
    }
}

// 签名材料**不进仓库**（v0.1-beta6 红队 P1-A）。
//
// 口径与 org.lsposed.lsplugin.apksign 的四个属性一致，但取值来源换了：
//   * keystore：-PandroidStoreFile / ANDROID_STORE_FILE / 本机 ~/.android-keys/vector-zd.jks；
//   * 口令：ANDROID_STORE_PASSWORD / ANDROID_KEY_PASSWORD 环境变量，
//     或（CI 上）追加进 ~/.gradle/gradle.properties 的 -P 属性 —— 都不能进版本库。
//
// 旧实现有四件事不能保留：属性里带明文口令、找不到 keystore 就 logger.info 一句然后
// 静默套 debug key、每个 buildType 都无条件套同一个 signingConfig、以及那份"本地构建
// 没有 keystore 是设计如此"的注释。用 debug key 签出来的 manager.apk 能被安装、
// 能启动，但 daemon 编译进去的证书指纹认不出它，InstallerVerifier 直接拒装 ——
// 用户侧只看到"模块装上了却不生效"，这类问题在真机上极难归因。
fun secret(prop: String, env: String): String? =
    providers.gradleProperty(prop).orNull?.takeIf { it.isNotBlank() }
        ?: providers.environmentVariable(env).orNull?.takeIf { it.isNotBlank() }

val keyAliasName = secret("androidKeyAlias", "ANDROID_KEY_ALIAS") ?: "vectorzd"
val storePw = secret("androidStorePassword", "ANDROID_STORE_PASSWORD")
val keyPw = secret("androidKeyPassword", "ANDROID_KEY_PASSWORD")

val ksFile: File? =
    secret("androidStoreFile", "ANDROID_STORE_FILE")?.let { rootProject.file(it) }
        ?: listOf(
            File(System.getProperty("user.home") ?: "", ".android-keys/vector-zd.jks"),
            File("/root/.android-keys/vector-zd.jks"),
        ).firstOrNull { it.isFile }

val signed = ksFile?.isFile == true && storePw != null && keyPw != null

// release 任务缺料时报错用的清单，逐项说清楚缺的是哪一个、从哪儿补
val missingSigning: List<String> = buildList {
    if (ksFile?.isFile != true) {
        add("keystore（-PandroidStoreFile / ANDROID_STORE_FILE / ~/.android-keys/vector-zd.jks）")
    }
    if (storePw == null) add("storePassword（环境变量 ANDROID_STORE_PASSWORD）")
    if (keyPw == null) add("keyPassword（环境变量 ANDROID_KEY_PASSWORD）")
}

if (!signed) {
    logger.info("签名材料不全（缺 ${missingSigning.joinToString("、")}）：debug 变体可继续，release 会直接失败")
}

val defaultManagerPackageName = rootProject.extra["defaultManagerPackageName"] as String
val injectedPackageName = rootProject.extra["injectedPackageName"] as String
@Suppress("UNCHECKED_CAST")
val versionHashProvider = rootProject.extra["versionHashProvider"] as Provider<String>

android {
    namespace = defaultManagerPackageName

    buildFeatures {
        compose = true
        buildConfig = true
    }

    defaultConfig {
        applicationId = defaultManagerPackageName
        // Which build this manager is: the repository on CI, the machine when built locally from
        // a modified tree, and the short commit either way. See GitCommitHashValueSource.
        // The version code is `git rev-list --count origin/master`, so a branch build and the
        // official build of the same depth are indistinguishable by number — and the manager and
        // the daemon are flashed separately, so they can be different builds of the same number.
        // This is what tells them apart, and the status page shows both.
        buildConfigField("String", "VERSION_HASH", """"${versionHashProvider.get()}"""")
        buildConfigField("String", "MANAGER_PACKAGE_NAME", "\"$defaultManagerPackageName\"")
        buildConfigField("String", "INJECTED_PACKAGE_NAME", "\"$injectedPackageName\"")

        // The languages this module is actually translated into, listed from the resource folders
        // that carry our own strings.xml. AssetManager.getLocales() cannot answer this: it reports
        // every locale any dependency ships a resource for — AndroidX alone drags in dozens — plus
        // the pseudo-locales, so a picker built from it offers languages the app has never seen.
        //
        // English is added by hand because it is not in a `values-xx` folder to be found: it lives
        // in `values/`, the base the others fall back to. Scanning alone therefore listed every
        // language the app has *except* the one it is written in — and a picker without English is
        // one that someone who switched to Polish to see how it looked cannot use to switch back.
        val translations =
            (listOf("en") +
                    file("src/main/res")
                        .listFiles()
                        .orEmpty()
                        .filter { it.isDirectory && it.name.startsWith("values-") }
                        .filter { File(it, "strings.xml").exists() }
                        .map { it.name.removePrefix("values-").replace("-r", "-") })
                .sorted()
        buildConfigField("String", "TRANSLATIONS", "\"${translations.joinToString(",")}\"")
    }

    // ic_launcher.xml references @drawable/ic_statue_monochrome, which lives in the
    // daemon's resources. Any name collision between the two resource sets becomes a
    // build error, so keep additions on the daemon side namespaced.
    sourceSets { getByName("main") { res.directories.add("../daemon/src/main/res") } }

    packaging {
        resources {
            excludes += "META-INF/**"
            // Java resources only, so it is inert against the Android artifact, which ships its
            // public suffix list under assets/. Pinning the JVM variant would move that list back
            // to okhttp3/internal/publicsuffix/ and this line would then delete it.
            excludes += "okhttp3/**"
            excludes += "kotlin/**"
            excludes += "**.properties"
            excludes += "**.bin"
        }
    }

    dependenciesInfo.includeInApk = false

    if (signed) {
        signingConfigs.create("apksign") {
            storeFile = ksFile
            storePassword = storePw!!
            keyAlias = keyAliasName
            keyPassword = keyPw!!
            // Vector-ZD: 纯 APK v2 签名（v1=false, v2=true；AGP9 默认关闭 v3/v4）
            isV1SigningEnabled = false
            isV2SigningEnabled = true
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles("proguard-rules.pro")
        }
        // Every build type, not just release: the daemon reads this config back off whichever
        // variant it is building to embed the certificate, so debug has to carry one too.
        configureEach {
            signingConfig = signingConfigs.getByName(if (signed) "apksign" else "debug")
        }
    }
}

// Release 绝不能退化成 debug key —— 在任务图就绪、任何任务开始执行之前拦掉。
// 用 whenReady 而不是直接 throw：debug 变体（单元测试、本地看 UI）本来就不需要 keystore，
// 只有真正要产出 release 产物的那条命令才该失败。
gradle.taskGraph.whenReady {
    if (signed) return@whenReady
    val releaseTask =
        allTasks.firstOrNull { t ->
            val n = t.name
            n.contains("Release") &&
                (n.startsWith("assemble") || n.startsWith("bundle") || n.startsWith("package"))
        }
    if (releaseTask != null) {
        throw GradleException(
            "拒绝以 debug 签名产出 release 包（${releaseTask.path}）：缺 " +
                missingSigning.joinToString("、") +
                "。请设置环境变量 ANDROID_STORE_PASSWORD / ANDROID_KEY_PASSWORD，" +
                "并把 keystore 路径指向 -PandroidStoreFile。"
        )
    }
}

dependencies {
    implementation(projects.services.managerService)

    implementation(libs.gson)
    implementation(libs.okhttp)
    implementation(libs.okhttp.dnsoverhttps)
    implementation(libs.kotlinx.serialization.json)

    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.core.splashscreen)
    implementation(libs.androidx.webkit)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.kotlinx.coroutines.android)

    // The Compose BOM aligns every androidx.compose.* artifact; none of them is
    // pinned individually in the version catalog.
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.bundles.compose)

    implementation(libs.coil.compose)
    implementation(libs.coil.network.okhttp)

    // Tooling dependencies, debug builds only, for UI previews.
    debugImplementation(libs.androidx.compose.ui.tooling)
}
