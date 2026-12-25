//! `wall_secs` is over when that much time has passed since the start, and
//! not when the clock shows so many seconds more (T16, ADR-082).

use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

/// How far the current second has gone.
fn part() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().subsec_nanos() as f64 / 1e9
}

/// Started late in a second, and done 0.7 s before its time is over: by whole
/// seconds it would be over already.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attempt_that_starts_late_in_a_second_has_all_of_its_time() {
    let lab = Lab::new();
    std::fs::write(lab.ws.join("out"), "x").unwrap();
    let mut shown = 0;
    for n in 0..20 {
        let mut req = lab.request(&format!("a{n}"));
        (req["argv"], req["limits"]) = (json!(["sleep", "2.3"]), json!({"wall_secs": 3}));
        tokio::time::sleep(Duration::from_secs_f64((1.8 - part()) % 1.0)).await;
        let asked = Instant::now();
        let c = lab.start_with(req).await.unwrap();
        let late = part() >= 0.75;
        let res = c.result().await;
        // A machine that takes too long for either shows nothing: again.
        if !late || asked.elapsed() >= Duration::from_secs(3) {
            continue;
        }
        assert_eq!(res.state, State::Succeeded, "{:?}", res.failure);
        shown += 1;
        if shown == 3 {
            return;
        }
    }
    panic!("this machine is too slow for the test");
}
