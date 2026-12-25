//! `wall_secs` is over when that much time has passed since the start, and
//! not when the clock shows so many seconds more (T16, ADR-082).

use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

fn wall() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64()
}

/// Its command ends when the clock shows three seconds more than at its start,
/// so by whole seconds its 3 s are over. They are not: it started `part` of a
/// second after the clock had changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attempt_that_starts_late_in_a_second_has_all_of_its_time() {
    let lab = Lab::new();
    std::fs::write(lab.ws.join("out"), "x").unwrap();
    // How long the start may take is 1 - `part`, and how long the end may take
    // is `part`. A busy machine needs more for one of them: try until it fits.
    let (mut part, mut shown): (f64, _) = (0.6, 0);
    for n in 0..60 {
        tokio::time::sleep(Duration::from_secs_f64((1.0 + part - wall().fract()) % 1.0)).await;
        let (asked, second) = (Instant::now(), wall().floor());
        let script = format!("sleep(0.005) while time < {}", second + 3.0);
        let mut req = lab.request(&format!("a{n}"));
        (req["argv"], req["limits"]) =
            (json!(["perl", "-MTime::HiRes=time,sleep", "-e", script]), json!({"wall_secs": 3}));
        let c = lab.start_with(req).await.unwrap();
        let started = wall().floor() == second;
        let res = c.result().await;
        // Neither of these shows anything: it may have started in the next
        // second, or its time may really have been over.
        if !started {
            part = (part - 0.1).max(0.1);
        } else if asked.elapsed() >= Duration::from_secs(3) {
            part = (part + 0.1).min(0.9);
        } else {
            assert_eq!(res.state, State::Succeeded, "{:?}", res.failure);
            shown += 1;
            if shown == 3 {
                return;
            }
        }
    }
    panic!("this machine is too slow for the test: it showed what it is about {shown} times of 3");
}
