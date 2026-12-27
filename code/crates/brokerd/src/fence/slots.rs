//! Which `broker exec` sessions of each workload this daemon is running
//! (ADR-068). A start that consumed a fence waits here until every other
//! session of its workload has been torn down, so a superseded attempt is
//! gone, its placeholders included, before the newer one launches.

use crate::refusal::Refusal;
use execspec::FailureReason;
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How long a start waits for a superseded attempt to be torn down. It is
/// killed at once (SIGKILL); this bounds only its teardown.
pub const WAIT: Duration = Duration::from_secs(30);

type Key = (String, String);

#[derive(Default)]
pub struct Slots {
    running: Mutex<HashMap<Key, BTreeSet<String>>>,
    changed: tokio::sync::Notify,
}

/// One session's place among its workload's sessions; leaving is dropping it.
pub struct Slot {
    slots: Arc<Slots>,
    key: Key,
    id: String,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut m) = self.slots.running.lock()
            && let Some(ids) = m.get_mut(&self.key)
        {
            ids.remove(&self.id);
            if ids.is_empty() {
                m.remove(&self.key);
            }
        }
        self.slots.changed.notify_waiters();
    }
}

impl Slots {
    pub fn enter(self: &Arc<Self>, workspace_id: &str, workload_id: &str, session_id: &str) -> Slot {
        let key = (workspace_id.to_string(), workload_id.to_string());
        if let Ok(mut m) = self.running.lock() {
            m.entry(key.clone()).or_default().insert(session_id.to_string());
        }
        Slot { slots: self.clone(), key, id: session_id.to_string() }
    }

    fn alone(&self, s: &Slot) -> bool {
        self.running.lock().map(|m| m.get(&s.key).is_none_or(|ids| ids.iter().all(|i| *i == s.id))).unwrap_or(false)
    }

    /// Wait until `s` is its workload's only session. Refused `superseded`
    /// if `superseded()` becomes true meanwhile (a newer fence was taken),
    /// and `broker_unavailable` after `limit`.
    pub async fn wait_alone(&self, s: &Slot, superseded: impl Fn() -> bool, limit: Duration) -> Result<(), Refusal> {
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            let changed = self.changed.notified();
            if superseded() {
                return Err(Refusal::new(
                    FailureReason::Superseded,
                    "a newer attempt took the fence while this one waited",
                ));
            }
            if self.alone(s) {
                return Ok(());
            }
            // Woken by a teardown; re-checked at least every 200 ms.
            let tick = tokio::time::Instant::now() + Duration::from_millis(200);
            if tick >= deadline {
                return Err(Refusal::new(
                    FailureReason::BrokerUnavailable,
                    "the superseded attempt of this workload was not torn down in time",
                ));
            }
            tokio::select! {
                _ = changed => {}
                _ = tokio::time::sleep_until(tick) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_start_waits_for_the_older_session_and_gives_up_when_superseded() {
        let slots = Arc::new(Slots::default());
        let older = slots.enter("ws", "wl", "s5");
        let other = slots.enter("ws", "other", "s1");
        let newer = slots.enter("ws", "wl", "s7");
        let waiting = {
            let slots = slots.clone();
            tokio::spawn(async move { slots.wait_alone(&newer, || false, WAIT).await.map(|()| newer) })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiting.is_finished(), "the older session is still there");
        drop(older);
        let newer = waiting.await.unwrap().unwrap();
        drop(other);
        // A newer fence taken while waiting refuses it.
        let _older = slots.enter("ws", "wl", "s8");
        let r = slots.wait_alone(&newer, || true, WAIT).await.unwrap_err();
        assert_eq!(r.reason, FailureReason::Superseded);
        let r = slots.wait_alone(&newer, || false, Duration::from_millis(250)).await.unwrap_err();
        assert_eq!(r.reason, FailureReason::BrokerUnavailable);
    }
}
