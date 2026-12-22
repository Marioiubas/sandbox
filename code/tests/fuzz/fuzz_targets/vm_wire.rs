//! What a hostile guest sends its supervisor, and an ordinary user the root
//! helper (ADR-075): reading never panics; an output is never longer than
//! its bound, and its length is what was written; a request the helper
//! accepts is within its bounds and always gives the machine a memory, a
//! swap and a process limit.
#![no_main]
use libfuzzer_sys::fuzz_target;
use microvm::{jail, wire};

fuzz_target!(|data: &[u8]| {
    let Some((&n, data)) = data.split_first() else { return };
    match n % 5 {
        0 => {
            if let Ok(s) = wire::read_json::<wire::Started>(data) {
                let mut b = vec![];
                wire::write_json(&mut b, &s).unwrap();
                assert_eq!(wire::read_json::<wire::Started>(&b[..]).unwrap(), s);
            }
        }
        1 => {
            let _ = wire::read_json::<wire::Report>(data);
        }
        2 => {
            let max = u64::from(n) * 4;
            let mut out = vec![];
            if let Ok(Some((len, _))) = wire::read_output(data, &mut out, max) {
                assert_eq!(len, out.len() as u64);
            }
            assert!(out.len() as u64 <= max);
        }
        3 => {
            if let Ok(r) = jail::Request::parse(data) {
                assert!((jail::MIN_MIB..=1 << 20).contains(&r.mem_mib) && (1..=jail::MAX_VCPUS).contains(&r.vcpus));
                let g = r.cgroup();
                for f in ["memory.max", "memory.swap.max", "pids.max"] {
                    assert!(g.iter().any(|(k, v)| *k == f && v.parse::<u64>().is_ok()), "{f}");
                }
                assert_eq!(r.cpu_millicores.is_some(), g.iter().any(|(k, _)| *k == "cpu.max"));
            }
        }
        _ => {
            let _ = serde_json::from_slice::<jail::Ended>(data);
            let _ = serde_json::from_slice::<jail::Ready>(data);
        }
    }
});
