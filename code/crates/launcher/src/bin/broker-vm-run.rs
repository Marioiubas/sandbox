//! The microvm prototype's supervisor (ADR-075); started by brokerd only.

fn main() {
    #[cfg(target_os = "linux")]
    std::process::exit(launcher::backends::microvm::supervise::main());
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("microvm prototype: Firecracker runs only on Linux");
        std::process::exit(2);
    }
}
