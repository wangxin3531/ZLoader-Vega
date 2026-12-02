plugins { alias(libs.plugins.agp.lib) }

android {
    namespace = "org.matrix.vector.dex2oat"

    androidResources { enable = false }

    // v1.4.1: 纯 arm64-v8a 单架构（沿用全局 abiFilters），不编译 32 位 dex2oat wrapper。
    externalNativeBuild { cmake { path("src/main/cpp/CMakeLists.txt") } }
}
