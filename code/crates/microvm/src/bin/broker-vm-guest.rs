//! `/init` of a microVM (ADR-075).

fn main() {
    #[cfg(target_os = "linux")]
    if std::process::id() == 1 {
        microvm::guest::init();
    }
    eprintln!("microvm prototype: this program is only the init of a virtual machine");
    std::process::exit(2);
}
