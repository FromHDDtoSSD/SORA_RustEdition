//! Link the original icon into the Windows GUI's PE resource table.
//! Use the toolchain resource compiler. No build dependency or runtime file.
use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rustc-check-cfg=cfg(sora_bdb)");
    println!("cargo:rerun-if-env-changed=SORA_BDB_DIR");
    if env::var_os("SORA_BDB_DIR").is_some() {
        println!("cargo:rustc-cfg=sora_bdb");
    }
    println!("cargo:rerun-if-changed=resources/SorachanCoin.ico");
    println!("cargo:rerun-if-changed=resources/SorachanCoin.rc");
    println!("cargo:rerun-if-changed=resources/SorachanCoin.manifest");
    if env::var_os("CARGO_FEATURE_GUI").is_none()
        || env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
    {
        return;
    }
    let mut output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("sora-icon.o");
    let rc = "SorachanCoin.rc";
    let run = |cmd: &mut Command| {
        cmd.current_dir("resources")
            .status()
            .is_ok_and(|s| s.success())
    };
    let target = env::var("TARGET").unwrap();
    if target.ends_with("msvc") {
        output.set_extension("res");
        assert!(
            run(Command::new("rc.exe")
                .args(["/nologo", "/fo"])
                .arg(&output)
                .arg(rc)),
            "Windows SDK rc.exe required"
        );
    } else {
        let cross = target.split('-').next().unwrap();
        let ok = [
            format!("{cross}-w64-mingw32-windres"),
            "windres".to_string(),
        ]
        .iter()
        .any(|tool| {
            run(Command::new(tool)
                .args(["-i", rc, "-O", "coff", "-o"])
                .arg(&output))
        }) || run(Command::new("zig")
            .args(["rc", "/:target", cross, "/:output-format", "coff", "--", rc])
            .arg(&output));
        assert!(ok, "Windows icon requires windres or zig rc");
    }
    println!("cargo:rustc-link-arg-bin=sora-gui={}", output.display());
}
