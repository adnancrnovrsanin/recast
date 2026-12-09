//! HTTP health probing for `command` Stacks.

use std::thread;
use std::time::{Duration, Instant};

use crate::error::{RecastError, Result};

const POLL_INTERVAL: Duration = Duration::from_millis(500);
const MAX_REQUEST_SECS: u64 = 5;

/// Seam for the health request; `status` returns the HTTP status without following redirects.
pub trait HealthProbe: Send + Sync {
    fn status(&self, url: &str, timeout_secs: u64) -> Result<u16>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct UreqHealthProbe;

impl HealthProbe for UreqHealthProbe {
    fn status(&self, url: &str, timeout_secs: u64) -> Result<u16> {
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(Duration::from_secs(timeout_secs.max(1)))
            .build();
        match agent.get(url).call() {
            Ok(response) => Ok(response.status()),
            Err(ureq::Error::Status(code, _)) => Ok(code),
            Err(err) => Err(RecastError::HttpTransport { message: format!("{url}: {err}") }),
        }
    }
}

/// Polls every 500 ms until the status is below 500; `StackUnhealthy` when `timeout_secs` expires.
pub fn wait_healthy(probe: &dyn HealthProbe, url: &str, timeout_secs: u64) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now()).as_secs().clamp(1, MAX_REQUEST_SECS);
        let last = match probe.status(url, remaining) {
            Ok(code) if code < 500 => return Ok(()),
            Ok(code) => format!("HTTP {code}"),
            Err(err) => err.to_string(),
        };
        if Instant::now() + POLL_INTERVAL > deadline {
            return Err(RecastError::StackUnhealthy {
                message: format!("{url} did not become healthy within {timeout_secs}s (last: {last})"),
            });
        }
        thread::sleep(POLL_INTERVAL);
    }
}
