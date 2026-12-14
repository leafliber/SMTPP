use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=compat/nt60_compat.c");
    println!("cargo:rerun-if-env-changed=SMTPP_NT60_SHIM");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let enable_nt60 = env::var("SMTPP_NT60_SHIM").unwrap_or_default() == "1";

    if target_os == "windows" && enable_nt60 {
        let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
        let obj_path = out_dir.join("nt60_compat.o");
        let lib_path = out_dir.join("libnt60compat.a");

        let cc = env::var("CC_x86_64_pc_windows_gnu")
            .unwrap_or_else(|_| "x86_64-w64-mingw32-gcc".to_string());
        let ar = env::var("AR_x86_64_pc_windows_gnu")
            .unwrap_or_else(|_| "x86_64-w64-mingw32-ar".to_string());

        let status = Command::new(&cc)
            .args([
                "-O2",
                "-c",
                "compat/nt60_compat.c",
                "-o",
                obj_path.to_str().unwrap(),
            ])
            .status()
            .expect("failed to invoke MinGW gcc for nt60_compat.c");
        assert!(status.success(), "nt60_compat.c compilation failed");

        let ar_status = Command::new(&ar)
            .args(["rcs", lib_path.to_str().unwrap(), obj_path.to_str().unwrap()])
            .status()
            .expect("failed to invoke MinGW ar for libnt60compat.a");
        assert!(ar_status.success(), "libnt60compat.a archiving failed");

        println!("cargo:rustc-link-search=native={}", out_dir.display());
        println!("cargo:rustc-link-lib=static=nt60compat");
    }
}
