use std::{env, path::PathBuf, process::Command};
fn main() {
    println!("cargo:rustc-check-cfg=cfg(has_bdb)");
    println!("cargo:rerun-if-env-changed=SORA_BDB_DIR");
    println!("cargo:rerun-if-changed=index.c");
    let Some(root) = env::var_os("SORA_BDB_DIR").map(PathBuf::from) else {
        return;
    };
    for f in ["db.h", "libdb.a"] {
        let f = root.join(f);
        assert!(f.is_file(), "missing {}", f.display());
        println!("cargo:rerun-if-changed={}", f.display());
    }
    let target = env::var("TARGET").unwrap().replace('-', "_");
    let tool = |name: &str, default: &str| {
        env::var(format!("{name}_{target}"))
            .or_else(|_| env::var(name))
            .unwrap_or_else(|_| default.into())
    };
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let obj = out.join("index.o");
    assert!(
        Command::new(tool("CC", "cc"))
            .args(["-c", "-O2", "-I"])
            .arg(&root)
            .arg("index.c")
            .arg("-o")
            .arg(&obj)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(tool("AR", "ar"))
            .arg("rcs")
            .arg(out.join("libsoraindex.a"))
            .arg(&obj)
            .status()
            .unwrap()
            .success()
    );
    println!("cargo:rustc-cfg=has_bdb");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-search=native={}", root.display());
    println!("cargo:rustc-link-lib=static=soraindex");
    println!("cargo:rustc-link-lib=static=db");
}
