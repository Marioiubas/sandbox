//! The microvm prototype's root helper (ADR-075).

fn main() {
    #[cfg(target_os = "linux")]
    std::process::exit(microvm::helper::main());
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("microvm prototype: Firecracker runs only on Linux");
        std::process::exit(2);
    }
}
