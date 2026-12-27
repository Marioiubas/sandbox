//! A request that was not run, and why.

use execspec::FailureReason;

/// Why a request was not run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub reason: FailureReason,
    pub message: String,
}

impl Refusal {
    pub fn new(reason: FailureReason, message: impl Into<String>) -> Self {
        Refusal { reason, message: message.into() }
    }
}
