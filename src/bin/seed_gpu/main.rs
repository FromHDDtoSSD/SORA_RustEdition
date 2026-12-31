//! Optional Ubuntu build. Keep EGL and OpenGL out of the static soracoind
//! binary, wallet, network handlers and consensus verifier.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod egl;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn main() {
    if !std::env::args().any(|s| matches!(s.as_str(), "--l2-seed" | "--l2-status" | "--l2-stop")) {
        eprintln!("soracoind-gpu --l2-seed --help");
        std::process::exit(2);
    }
    if let Err(e) = sorachan::node::run_with_accelerator(Some(egl::open)) {
        eprintln!("soracoind-gpu: {e}");
        std::process::exit(1)
    }
}
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn main() {
    eprintln!("Requires Linux with glibc and EGL. Use soracoind --l2-seed --l2-pow for CPU.");
    std::process::exit(2);
}
