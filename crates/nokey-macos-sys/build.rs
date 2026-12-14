fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }

    for path in [
        "c/nokey_macos.h",
        "c/buildtrust.c",
        "c/handover.c",
        "c/keychain_ops.c",
        "c/presence.m",
    ] {
        println!("cargo:rerun-if-changed={path}");
    }

    cc::Build::new()
        .include("c")
        .files(["c/buildtrust.c", "c/handover.c", "c/keychain_ops.c"])
        .flag("-std=c11")
        .flag("-Wno-deprecated-declarations")
        .compile("nokey_macos_c");

    cc::Build::new()
        .include("c")
        .file("c/presence.m")
        .flag("-fobjc-arc")
        .compile("nokey_macos_objc");

    for framework in [
        "Security",
        "CoreFoundation",
        "LocalAuthentication",
        "Foundation",
    ] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
}
