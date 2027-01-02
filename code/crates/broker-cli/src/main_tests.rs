use super::*;
use clap::CommandFactory;

/// I8: enumerate every flag of every subcommand; none may name a way to
/// turn off isolation, egress control or brokering.
#[test]
fn no_flag_disables_isolation() {
    let forbidden = [
        "sandbox",
        "insecure",
        "direct",
        "allow-all",
        "no-proxy",
        "unsafe",
        "yolo",
        "skip",
        "disable",
        "bypass",
        "trust",
        "host-network",
        "no-audit",
    ];
    let root = Cli::command();
    let mut stack = vec![root];
    let mut seen = 0;
    while let Some(c) = stack.pop() {
        for a in c.get_arguments() {
            let name = a.get_long().unwrap_or(a.get_id().as_str()).to_lowercase();
            seen += 1;
            for f in forbidden {
                assert!(!name.contains(f), "flag --{name} on `{}` looks like an isolation bypass", c.get_name());
            }
        }
        stack.extend(c.get_subcommands().cloned());
    }
    assert!(seen > 0);
    let run = Cli::command().find_subcommand("run").unwrap().clone();
    let longs: Vec<_> = run.get_arguments().filter_map(|a| a.get_long()).collect();
    assert_eq!(longs, vec!["profile"], "run accepts exactly one option; review any addition against I8");
    let learn = Cli::command().find_subcommand("learn").unwrap().clone();
    let longs: Vec<_> = learn.get_arguments().filter_map(|a| a.get_long()).collect();
    assert_eq!(longs, vec!["profile"], "learn accepts exactly one option; review any addition against I8");
    let exec = Cli::command().find_subcommand("exec").unwrap().clone();
    let longs: Vec<_> = exec.get_arguments().filter_map(|a| a.get_long()).collect();
    assert_eq!(
        longs,
        vec!["request", "result", "plan", "receipt", "inbound-fd"],
        "exec takes a request, a result path, --plan (admission only, runs nothing), --receipt (an output path \
         only) and --inbound-fd (a socket that is refused unless the request names a port and the host's policy \
         allows one) (I8, ADR-050, ADR-055, ADR-064, ADR-095)"
    );
}

#[test]
fn agent_flags_after_dashdash_are_passed_verbatim() {
    let cli =
        Cli::try_parse_from(["broker", "run", "--", "claude", "--dangerously-skip-permissions", "--profile", "x"])
            .unwrap();
    match cli.command {
        Command::Run { profile, command } => {
            assert_eq!(profile, None);
            assert_eq!(command, vec!["claude", "--dangerously-skip-permissions", "--profile", "x"]);
        }
        _ => panic!(),
    }
    assert!(Cli::try_parse_from(["broker", "run"]).is_err(), "a command is required");
}
