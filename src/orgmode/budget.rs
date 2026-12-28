//! Per-person spend cap, checked by the hook before a prompt or a tool runs.
//!
//! The answer comes from `GET /api/enterprise/devices/{id}/budget` through
//! [`OrgApi`], so it presents the device certificate like every other call.
//! A short cache keeps the hook off the network on every tool call.
//! The caller passes the org settings from the signature-checked policy.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::engine::OrgPolicyCfg;

use super::client::OrgApi;
use super::state::{shield_dir, OrgState};

const CACHE: &str = "budget.json";
const FRESH_SECS: u64 = 20;
const LAST_KNOWN_SECS: u64 = 15 * 60;
const FETCH_TIMEOUT: Duration = Duration::from_millis(1500);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedBudget {
    /// A cached answer is only good for the device that asked.
    #[serde(default)]
    device_id: String,
    fetched_at: u64,
    allowed: bool,
    known: bool,
    spent: f64,
    cap: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BudgetVerdict {
    /// False when the hook should refuse the prompt or the tool call.
    pub allow: bool,
    /// Set when the person is over the cap or the cap could not be checked.
    pub reason: String,
}

impl BudgetVerdict {
    fn ok() -> Self {
        Self { allow: true, reason: String::new() }
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn cache_path() -> Option<PathBuf> {
    shield_dir().ok().map(|d| d.join(CACHE))
}

fn read_cache(device_id: &str) -> Option<CachedBudget> {
    let raw = std::fs::read(cache_path()?).ok()?;
    serde_json::from_slice::<CachedBudget>(&raw).ok().filter(|c| c.device_id == device_id)
}

fn write_cache(b: &CachedBudget) {
    if let (Some(path), Ok(bytes)) = (cache_path(), serde_json::to_vec(b)) {
        let _ = super::write_private(&path, &bytes);
    }
}

/// Runs on its own thread: hooks are called from inside a tokio runtime,
/// where a nested `block_on` panics.
fn fetch(state: &OrgState) -> Option<CachedBudget> {
    let state = state.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().ok()?;
        let api = OrgApi::from_state(&state);
        let answer = rt.block_on(async {
            tokio::time::timeout(FETCH_TIMEOUT, api.get_budget(&state.device_id)).await
        });
        let budget = match answer {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => {
                eprintln!("[shield] spend check failed: {e}");
                return None;
            }
            Err(_) => {
                eprintln!("[shield] spend check timed out");
                return None;
            }
        };
        Some(CachedBudget {
            device_id: state.device_id.clone(),
            fetched_at: now(),
            allowed: budget.get("allowed")?.as_bool()?,
            known: budget.get("known").and_then(|v| v.as_bool()).unwrap_or(false),
            spent: budget.get("spent").and_then(|v| v.as_f64()).unwrap_or(0.0),
            cap: budget.get("cap").and_then(|v| v.as_f64()),
        })
    })
    .join()
    .ok()
    .flatten()
}

fn verdict_from(b: &CachedBudget, org: &OrgPolicyCfg) -> BudgetVerdict {
    if b.allowed {
        return BudgetVerdict::ok();
    }
    let reason = match (b.known, b.cap) {
        (false, _) => "Smartflow doesn't recognize this person, and the org refuses unknown people. Ask your admin.".to_string(),
        (true, Some(cap)) => format!(
            "Your AI spend cap is reached (${:.2} of ${:.2}). Ask your admin to raise it.",
            b.spent, cap
        ),
        (true, None) => "Your AI spend is blocked by your org. Ask your admin.".to_string(),
    };
    BudgetVerdict { allow: org.spend_enforce.trim() != "block", reason }
}

/// `fresh` is a cached answer young enough to skip the network, `fetched` the
/// server's answer, `stale` the last one we saw.
fn resolve(
    org: &OrgPolicyCfg,
    fetched: Option<&CachedBudget>,
    stale: Option<&CachedBudget>,
    now: u64,
) -> BudgetVerdict {
    if let Some(b) = fetched {
        return verdict_from(b, org);
    }
    let unavailable = "Smartflow could not check the spend cap.".to_string();
    match org.spend_offline.trim() {
        "deny" => BudgetVerdict { allow: org.spend_enforce.trim() != "block", reason: unavailable },
        "allow" => BudgetVerdict::ok(),
        _ => match stale.filter(|b| now.saturating_sub(b.fetched_at) <= LAST_KNOWN_SECS) {
            Some(b) => verdict_from(b, org),
            None => BudgetVerdict::ok(),
        },
    }
}

/// Check the enrolled person's cap. `org` must come from the verified policy.
pub fn check(org: &OrgPolicyCfg) -> BudgetVerdict {
    let Ok(Some(state)) = OrgState::load() else {
        return BudgetVerdict::ok();
    };
    let cached = read_cache(&state.device_id);
    if let Some(b) = cached.as_ref().filter(|b| now().saturating_sub(b.fetched_at) <= FRESH_SECS) {
        return verdict_from(b, org);
    }
    let fetched = fetch(&state);
    if let Some(b) = &fetched {
        write_cache(b);
    }
    resolve(org, fetched.as_ref(), cached.as_ref(), now())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn org(enforce: &str, offline: &str) -> OrgPolicyCfg {
        OrgPolicyCfg {
            spend_enforce: enforce.into(),
            spend_offline: offline.into(),
            ..OrgPolicyCfg::default()
        }
    }

    fn budget(allowed: bool, at: u64) -> CachedBudget {
        CachedBudget { device_id: "d".into(), fetched_at: at, allowed, known: true, spent: 2.0, cap: Some(1.0) }
    }

    #[test]
    fn under_cap_allows_quietly() {
        assert_eq!(resolve(&org("block", "last_known"), Some(&budget(true, 1)), None, 1), BudgetVerdict::ok());
    }

    #[test]
    fn over_cap_blocks_only_when_enforcing() {
        let b = budget(false, 1);
        assert!(!resolve(&org("block", "last_known"), Some(&b), None, 1).allow);
        let report = resolve(&org("report", "last_known"), Some(&b), None, 1);
        assert!(report.allow);
        assert!(report.reason.contains("$2.00 of $1.00"));
    }

    #[test]
    fn default_policy_is_report_only() {
        assert!(verdict_from(&budget(false, 1), &OrgPolicyCfg::default()).allow);
    }

    #[test]
    fn unreachable_uses_last_known_until_it_expires() {
        let o = org("block", "last_known");
        let b = budget(false, 100);
        assert!(!resolve(&o, None, Some(&b), 100 + LAST_KNOWN_SECS).allow);
        assert!(resolve(&o, None, Some(&b), 101 + LAST_KNOWN_SECS).allow);
        assert!(resolve(&o, None, None, 100).allow);
    }

    #[test]
    fn unreachable_follows_the_offline_setting() {
        let b = budget(false, 100);
        assert!(resolve(&org("block", "allow"), None, Some(&b), 100).allow);
        assert!(!resolve(&org("block", "deny"), None, None, 100).allow);
        assert!(resolve(&org("report", "deny"), None, None, 100).allow);
    }
}
