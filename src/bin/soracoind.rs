#![forbid(unsafe_code)]
fn main() {
    if let Err(e) = sorachan::node::run() {
        eprintln!("soracoind: {e}");
        std::process::exit(1);
    }
}
