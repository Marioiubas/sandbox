use super::*;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;

fn policy(text: &str) -> PolicyFile {
    policy::config::parse_policy_str(&format!("version = 1\n{text}")).unwrap()
}

fn req(inbound: serde_json::Value) -> ExecutionRequest {
    let mut r = serde_json::json!({
        "version": "broker.exec/v1", "workspace_id": "w", "workload_id": "w", "attempt_id": "t",
        "argv": ["true"], "workspace": "/x", "isolation": "broker", "policy_digest": "sha256:0", "not_after": 1
    });
    if !inbound.is_null() {
        r["inbound"] = inbound;
    }
    serde_json::from_value(r).unwrap()
}

/// Only on a host that can, whose policy says so, and where nothing names
/// the only places the workload's data may go.
#[test]
fn a_way_in_needs_the_host_and_its_policy() {
    use FailureReason::*;
    let on = policy("[inbound]\nallow = true\n");
    let r = req(serde_json::json!({"port": 8080}));
    let why = |p: &PolicyFile, r: &ExecutionRequest, tier, restricted| {
        admit_request(p, r, tier, restricted).err().map(|e| e.reason)
    };
    let broker = Some(Isolation::Broker);
    for tier in [None, Some(Isolation::Container), Some(Isolation::Microvm)] {
        assert_eq!(why(&on, &r, tier, false), Some(InboundUnsupported), "{tier:?}");
    }
    // Without one there is nothing to refuse, whatever the host is.
    assert_eq!(why(&policy(""), &req(serde_json::Value::Null), None, true), None);
    if !launcher::INBOUND {
        assert_eq!(why(&on, &r, broker, false), Some(InboundUnsupported));
        return;
    }
    assert_eq!(why(&on, &r, broker, false), None);
    assert_eq!(why(&policy(""), &r, broker, false), Some(InboundDenied), "off unless the policy says so");
    assert_eq!(why(&policy("[inbound]\n"), &r, broker, false), Some(InboundDenied));
    assert_eq!(why(&on, &r, broker, true), Some(InboundDenied), "under a restriction overlay");
    let bridge = req(serde_json::json!({"port": launcher::BRIDGE_PORT}));
    assert_eq!(why(&on, &bridge, broker, false), Some(InvalidRequest));
    let mut routed = r.clone();
    routed.data_policy = Some(
        serde_json::from_value(serde_json::json!({
            "version": "v",
            "decisions": [{"id": "d", "authority": "a", "decision_format": "f", "policy_digest": "sha256:0",
                           "destination": "x", "route": "direct", "obligations": []}],
        }))
        .unwrap(),
    );
    assert_eq!(why(&on, &routed, broker, false), Some(InboundDenied), "with a data-policy route");
}

#[test]
fn the_socket_and_the_request_come_together() {
    let d = tempfile::tempdir().unwrap();
    let with = req(serde_json::json!({"port": 8080}));
    let without = req(serde_json::Value::Null);
    let n = std::cell::Cell::new(0);
    let listener = || -> OwnedFd {
        n.set(n.get() + 1);
        UnixListener::bind(d.path().join(n.get().to_string())).unwrap().into()
    };
    assert_eq!(claim(Some(&with), Some(listener())).unwrap().unwrap().port, 8080);
    assert!(claim(Some(&without), None).unwrap().is_none());
    assert!(claim(None, None).unwrap().is_none());
    let (one, _other) = std::os::unix::net::UnixStream::pair().unwrap();
    let bad: [(Option<&ExecutionRequest>, Option<OwnedFd>); 7] = [
        (Some(&with), None),
        (Some(&without), Some(listener())),
        (None, Some(listener())),
        (Some(&with), Some(one.into())),
        (Some(&with), Some(UnixDatagram::unbound().unwrap().into())),
        (Some(&with), Some(std::net::TcpListener::bind("127.0.0.1:0").unwrap().into())),
        (Some(&with), Some(std::fs::File::open("/dev/null").unwrap().into())),
    ];
    for (i, (r, fd)) in bad.into_iter().enumerate() {
        if i == 3 && !cfg!(target_os = "linux") {
            continue; // connected, not listening: only Linux tells
        }
        assert_eq!(claim(r, fd).unwrap_err().reason, FailureReason::InvalidRequest, "case {i}");
    }
}

#[test]
fn three_descriptors_or_four() {
    let null = || -> OwnedFd { std::fs::File::open("/dev/null").unwrap().into() };
    for (n, ok) in [(0, None), (2, None), (3, Some(false)), (4, Some(true)), (5, None)] {
        let got = split((0..n).map(|_| null()).collect()).ok().map(|(_, fourth)| fourth.is_some());
        assert_eq!(got, ok, "{n} descriptors");
    }
}

/// It does not pass to what this process starts.
#[test]
fn an_inherited_descriptor_goes_no_further() {
    let (r, _w) = std::io::pipe().unwrap();
    // SAFETY: a copy without close-on-exec, as a parent would leave it.
    let n = unsafe { libc::dup(r.as_raw_fd()) };
    let fd = inherited(n).unwrap();
    // SAFETY: reads a flag.
    assert_eq!(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) }, libc::FD_CLOEXEC);
    for bad in [-1, 0, 2, 1_000_000] {
        assert!(inherited(bad).is_err(), "{bad}");
    }
}
