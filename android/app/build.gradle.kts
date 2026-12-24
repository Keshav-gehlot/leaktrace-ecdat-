plugins {
    id("com.android.application")
    id("com.chaquo.python")
}

// Every build gets a higher number, as the other installers do (scripts/build_installers.py).
val run = System.getenv("GITHUB_RUN_NUMBER")?.toInt() ?: 1
val base = Regex("^version = \"([\\d.]+)\"", RegexOption.MULTILINE).find(file("../../pyproject.toml").readText())!!.groupValues[1]

// The app runs the same Python files as the desktop agent; only these are packed.
val shared = layout.buildDirectory.dir("shared").get().asFile
copy {
    from("../../src/leaktrace") {
        include("__init__.py", "agent.py", "device.py", "extract.py", "leakwatch.py", "merkle.py", "network.py", "ocr.py", "privacy.py", "update.py", "watch.py",
                // to sign for documents and open them, sealed ones and personal copies too
                "fetch.py", "keystore.py", "pqcore.py", "wire.py", "receipts.py", "witness.py", "gate.py", "sealed.py", "sharing.py",
                "personal.py", "opening.py", "wording.py", "lettermark.py", "embedding.py", "accusation.py", "looks.py",
                "web/LICENSES.txt")          // of the fonts and icons in res/
    }
    into(File(shared, "leaktrace"))
}

android {
    namespace = "org.leaktrace.agent"
    compileSdk = 35
    defaultConfig {
        applicationId = "org.leaktrace.agent"
        minSdk = 26
        targetSdk = 34
        versionCode = run
        versionName = "$base.$run"
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
    }
    buildTypes {
        // Signed with the build machine's debug key, which is another one on every machine: good for trying it by hand.
        // Published versions are signed again with the project's own key (.github/workflows/build.yml).
        release { signingConfig = signingConfigs.getByName("debug") }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    // Google Play restricts all-files access; this app is installed by the organisation, not from Play.
    lint { disable += "ScopedStorage" }
}

dependencies {
    implementation("androidx.dynamicanimation:dynamicanimation:1.1.0")      // springs for touch and pages (Ui.java)
    implementation("org.bouncycastle:bcprov-jdk18on:1.83")                  // ML-DSA and ML-KEM (Crypto.java)
}

chaquopy {
    defaultConfig {
        version = "3.13"        // the device link needs TLS with pre-shared keys (network.py)
        pip {
            install("pypdf>=6")
            install("olefile>=0.47")
            install("xlrd>=2.0.2")
            install("slh-dsa==0.2.5")   // for witnesses that sign with SLH-DSA (pqcore.py)
            // published as source only, which the phone build does not take; make the wheel first:
            //   pip wheel --no-deps access-parser==0.0.6 -w android/wheels
            install("../wheels/access_parser-0.0.6-py3-none-any.whl")
        }
    }
    sourceSets { getByName("main") { srcDir(shared) } }
}
