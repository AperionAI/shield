//! Read token counts from local agent sessions and send them to Smartflow.
//!
//! Claude Code and Codex write usage into their session files. Cursor does
//! not, so Cursor usage is an estimate from the prompt text, labeled as one.
//!
//! The hook only queues and starts `--report-usage` in the background. That
//! process waits for the session file to settle, then uploads. Each usage id
//! is sent once, and nothing from before the first run is sent. Agents whose
//! calls already go through the gateway are marked, and the server logs them
//! without charging again.
//!
//! One upload covers every agent, and any agent's hook can start it. Only the
//! agent's own hook sees that agent's environment, so each hook notes how its
//! session is routed and the upload reads the note.
//!
//! The same run sends the heartbeat and refreshes the signed policy. A laptop
//! that only has hooks runs no guard process, so nothing else would.

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::client::{OrgApi, OrgApiError};
use super::state::{shield_dir, OrgState};

const LEDGER: &str = "usage-sent.json";
const QUEUE: &str = "usage-queue.jsonl";
const LOCK: &str = "usage.lock";
const SESSIONS: &str = "usage-sessions";
const SESSION_REFRESH_SECS: u64 = 24 * 3600;
const SETTLE: Duration = Duration::from_secs(8);
const LOCK_STALE_SECS: u64 = 180;
const UPLOAD_LIMIT: Duration = Duration::from_secs(90);
/// Rows older than this are never sent, so the ledger can forget them later.
const MAX_ROW_AGE_SECS: u64 = 3 * 24 * 3600;
const LEDGER_KEEP_SECS: u64 = 7 * 24 * 3600;
const CHECK_IN_SECS: u64 = 60;
const MAX_QUEUE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Ledger {
    /// First run. Older usage belongs to before this feature was on.
    since: u64,
    /// usage id to the time it was sent.
    sent: BTreeMap<String, u64>,
    /// Last heartbeat and policy refresh.
    checked_in: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Row {
    usage_id: String,
    agent: String,
    model: String,
    prompt_tokens: u64,
    completion_tokens: u64,
    cached_tokens: u64,
    cache_write_tokens: u64,
    conversation_id: String,
    cost_basis: String,
    at: u64,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn file(name: &str) -> Option<PathBuf> {
    shield_dir().ok().map(|d| d.join(name))
}

fn load_ledger() -> Ledger {
    file(LEDGER)
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_ledger(l: &Ledger) {
    if let (Some(path), Ok(bytes)) = (file(LEDGER), serde_json::to_vec(l)) {
        let _ = super::write_private(&path, &bytes);
    }
}

fn home() -> PathBuf {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.trim().split_once("://").map(|(_, r)| r)?;
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let host = host.split(':').next()?.to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// The enrolled gateway answers on `smartflow_url` and, for agents without a
/// device certificate, `operator_url`.
fn is_gateway(url: &str, state: &OrgState) -> bool {
    let Some(host) = host_of(url) else { return false };
    [Some(state.smartflow_url.as_str()), state.operator_url.as_deref()]
        .into_iter()
        .flatten()
        .filter_map(host_of)
        .any(|h| h == host)
}

/// How one agent session reaches its model, seen from inside that session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Route {
    claude_routed: bool,
    codex_routed: bool,
    claude_subscription: bool,
    codex_subscription: bool,
}

impl Route {
    fn here(state: &OrgState) -> Self {
        Self {
            claude_routed: claude_routed(state),
            codex_routed: codex_routed(state),
            claude_subscription: own_subscription("claude"),
            codex_subscription: own_subscription("codex"),
        }
    }

    /// `(routed_through_gateway, own_subscription)`.
    fn of(self, agent: &str) -> (bool, bool) {
        match agent {
            "claude" => (self.claude_routed, self.claude_subscription),
            "codex" => (self.codex_routed, self.codex_subscription),
            _ => (false, false),
        }
    }
}

/// Codex names its session file `rollout-<time>-<session id>`.
fn session_key(id: &str) -> Option<String> {
    let id = match id.strip_prefix("rollout-") {
        Some(rest) => rest.get(rest.len().checked_sub(36)?..)?,
        None => id,
    };
    let ok = !id.is_empty()
        && id.len() <= 100
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ok.then(|| id.to_string())
}

fn age_secs(path: &Path) -> Option<u64> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    Some(modified.elapsed().map_or(0, |d| d.as_secs()))
}

fn load_route(dir: &Path, session: &str) -> Option<Route> {
    let bytes = std::fs::read(dir.join(format!("{}.json", session_key(session)?))).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn save_route(dir: &Path, session: &str, route: Route) {
    let Some(key) = session_key(session) else { return };
    let path = dir.join(format!("{key}.json"));
    let fresh = age_secs(&path).is_some_and(|a| a < SESSION_REFRESH_SECS);
    if fresh && load_route(dir, session) == Some(route) {
        return;
    }
    if let Ok(bytes) = serde_json::to_vec(&route) {
        let _ = std::fs::create_dir_all(dir);
        let _ = super::write_private(&path, &bytes);
    }
}

fn forget_old_routes(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for path in entries.flatten().map(|e| e.path()) {
        if age_secs(&path).is_some_and(|a| a > LEDGER_KEEP_SECS) {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Called by a Claude Code or Codex hook, inside that agent's environment.
pub fn note_session(session: Option<&str>) {
    let (Some(session), Some(dir)) = (session, file(SESSIONS)) else { return };
    let Ok(Some(state)) = OrgState::load() else { return };
    save_route(&dir, session, Route::here(&state));
}

fn env_url(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.trim().is_empty())
}

fn settings_url(path: &Path) -> Option<String> {
    let v: Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    v.pointer("/env/ANTHROPIC_BASE_URL").and_then(Value::as_str).map(str::to_string)
}

/// Managed settings win inside Claude Code. The environment is next, since a
/// hook sees what its session uses. The user's settings file covers a session
/// that left no note.
fn claude_url(managed: &Path, env: Option<String>, user: &Path) -> Option<String> {
    settings_url(managed).or(env).or_else(|| settings_url(user))
}

fn claude_routed(state: &OrgState) -> bool {
    // Claude Desktop takes its gateway from its own file, whatever address it
    // hands the Claude Code inside it.
    let desktop = std::env::var("CLAUDE_CODE_ENTRYPOINT").is_ok_and(|v| v.contains("desktop"))
        && super::claude_desktop::applied_gateway(&super::claude_desktop::default_dir())
            .is_some_and(|u| is_gateway(&u, state));
    desktop
        || claude_url(
            &super::claude_managed::default_path(),
            env_url("ANTHROPIC_BASE_URL"),
            &home().join(".claude").join("settings.json"),
        )
        .is_some_and(|u| is_gateway(&u, state))
}

fn codex_routed(state: &OrgState) -> bool {
    env_url("OPENAI_BASE_URL").is_some_and(|v| is_gateway(&v, state)) || codex_config_routed(state)
}

fn codex_config_routed(state: &OrgState) -> bool {
    std::fs::read_to_string(home().join(".codex").join("config.toml"))
        .map(|t| codex_text_routed(&t, state))
        .unwrap_or(false)
}

fn codex_text_routed(toml: &str, state: &OrgState) -> bool {
    toml.lines()
        .map(str::trim)
        .filter(|l| l.contains("base_url") && !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .any(|(_, v)| is_gateway(v.trim().trim_matches(['"', '\'']), state))
}

/// Signed in with a flat-price plan instead of an API key. The gateway logs
/// those calls and does not charge them, so this does the same.
fn own_subscription(agent: &str) -> bool {
    let set = |k: &str| std::env::var(k).is_ok_and(|v| !v.trim().is_empty());
    let read = |p: PathBuf| {
        std::fs::read(p).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok())
    };
    match agent {
        "claude" => {
            if ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX"]
                .iter()
                .any(|k| set(k))
            {
                return false;
            }
            set("CLAUDE_CODE_OAUTH_TOKEN")
                || read(home().join(".claude.json")).is_some_and(|v| v["oauthAccount"].is_object())
        }
        "codex" => {
            !set("OPENAI_API_KEY")
                && read(home().join(".codex").join("auth.json"))
                    .is_some_and(|v| v["OPENAI_API_KEY"].is_null() && v["tokens"].is_object())
        }
        _ => false,
    }
}

fn session_files(dir: &Path, depth: u8, since: u64, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_dir() {
            if depth > 1 {
                session_files(&path, depth - 1, since, out);
            }
            continue;
        }
        let modified = meta
            .modified()
            .ok()
            .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        if modified >= since && path.extension().is_some_and(|e| e == "jsonl") {
            out.push(path);
        }
    }
}

fn row_time(v: &Value) -> u64 {
    v.get("timestamp")
        .and_then(Value::as_str)
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map_or(0, |t| t.timestamp().max(0) as u64)
}

fn num(v: &Value, key: &str) -> u64 {
    v.get(key).and_then(Value::as_u64).unwrap_or(0)
}

/// Claude writes one line per content block, all with the same `message.id`
/// and the same usage. The highest count for an id is the final one.
fn claude_rows(text: &str) -> Vec<Row> {
    let mut by_id: HashMap<String, Row> = HashMap::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
        let Some(usage) = v.pointer("/message/usage") else { continue };
        let Some(id) = v.pointer("/message/id").and_then(Value::as_str) else { continue };
        let row = Row {
            usage_id: format!("claude:{id}"),
            agent: "claude".into(),
            model: v.pointer("/message/model").and_then(Value::as_str).unwrap_or("").into(),
            prompt_tokens: num(usage, "input_tokens"),
            completion_tokens: num(usage, "output_tokens"),
            cached_tokens: num(usage, "cache_read_input_tokens"),
            cache_write_tokens: num(usage, "cache_creation_input_tokens"),
            conversation_id: v.get("sessionId").and_then(Value::as_str).unwrap_or("").into(),
            cost_basis: "measured".into(),
            at: row_time(&v),
        };
        match by_id.get(id) {
            Some(have) if have.completion_tokens >= row.completion_tokens => {}
            _ => {
                by_id.insert(id.to_string(), row);
            }
        }
    }
    by_id.into_values().collect()
}

/// Codex repeats a `token_count` event when only rate limits changed. The
/// running total names the turn, so a repeat gets the same id. Its
/// `input_tokens` includes the cached ones.
fn codex_rows(session: &str, text: &str) -> Vec<Row> {
    let mut model = String::new();
    let mut by_id: HashMap<String, Row> = HashMap::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
        if let Some(m) = v.pointer("/payload/model").and_then(Value::as_str) {
            model = m.to_string();
        }
        let Some(last) = v.pointer("/payload/info/last_token_usage") else { continue };
        let Some(total) = v.pointer("/payload/info/total_token_usage") else { continue };
        let cached = num(last, "cached_input_tokens");
        let id = format!("codex:{session}:{}", num(total, "total_tokens"));
        by_id.entry(id.clone()).or_insert(Row {
            usage_id: id,
            agent: "codex".into(),
            model: model.clone(),
            prompt_tokens: num(last, "input_tokens").saturating_sub(cached),
            completion_tokens: num(last, "output_tokens"),
            cached_tokens: cached,
            cache_write_tokens: 0,
            conversation_id: session.to_string(),
            cost_basis: "measured".into(),
            at: row_time(&v),
        });
    }
    by_id.into_values().collect()
}

fn queued_rows(text: &str) -> Vec<Row> {
    text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

/// Rows to send, oldest first.
fn unsent(rows: Vec<Row>, ledger: &Ledger, now: u64) -> Vec<Row> {
    let floor = ledger.since.max(now.saturating_sub(MAX_ROW_AGE_SECS));
    let mut out: Vec<Row> = rows
        .into_iter()
        .filter(|r| r.at >= floor && !ledger.sent.contains_key(&r.usage_id))
        .filter(|r| r.prompt_tokens + r.completion_tokens + r.cached_tokens + r.cache_write_tokens > 0)
        .collect();
    out.sort_by(|a, b| a.at.cmp(&b.at).then_with(|| a.usage_id.cmp(&b.usage_id)));
    out
}

/// Cursor's hook has no token counts. Four characters per token, and a reply
/// the same size as the prompt.
fn cursor_estimate(raw: &Value, prompt: &str, at: u64, nonce: u128) -> Option<Row> {
    let chars = prompt.chars().count() as u64;
    if chars == 0 {
        return None;
    }
    let text = |k: &str| raw.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let generation = text("generation_id");
    let id = if generation.is_empty() { nonce.to_string() } else { generation };
    let tokens = chars.div_ceil(4);
    let model = text("model");
    Some(Row {
        usage_id: format!("cursor:{id}"),
        agent: "cursor".into(),
        model: if model.is_empty() { "cursor".into() } else { model },
        prompt_tokens: tokens,
        completion_tokens: tokens,
        cached_tokens: 0,
        cache_write_tokens: 0,
        conversation_id: text("conversation_id"),
        cost_basis: "estimate".into(),
        at,
    })
}

/// Queue an estimate for a prompt Cursor is about to send.
pub fn queue_cursor_prompt(raw: &str, prompt: &str) {
    let Ok(v) = serde_json::from_str::<Value>(raw) else { return };
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let Some(row) = cursor_estimate(&v, prompt, now(), nonce) else { return };
    let (Some(path), Ok(line)) = (file(QUEUE), serde_json::to_string(&row)) else { return };
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > MAX_QUEUE_BYTES) {
        return;
    }
    if !path.exists() {
        let _ = super::write_private(&path, b"");
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(&path) {
        let _ = writeln!(f, "{line}");
    }
}

/// One uploader at a time. Dropping it releases the lock.
struct Lock(PathBuf);

impl Lock {
    fn take() -> Option<Self> {
        let path = file(LOCK)?;
        let age = std::fs::metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|m| m.elapsed().ok());
        if age.is_some_and(|a| a.as_secs() > LOCK_STALE_SECS) {
            let _ = std::fs::remove_file(&path);
        }
        std::fs::OpenOptions::new().write(true).create_new(true).open(&path).ok()?;
        Some(Self(path))
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Start the uploader and return. The hook does not wait for it.
pub fn spawn_report() {
    if file(LOCK).is_some_and(|p| {
        std::fs::metadata(p)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|m| m.elapsed().ok())
            .is_some_and(|a| a.as_secs() <= LOCK_STALE_SECS)
    }) {
        return;
    }
    let Ok(exe) = std::env::current_exe() else { return };
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--report-usage")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        cmd.creation_flags(0x0000_0008 | 0x0000_0200);
    }
    let _ = cmd.spawn();
}

/// `get_shieldset` verifies the signature before it returns, and the hook
/// verifies it again when it reads the cache.
async fn check_in(api: &OrgApi, state: &OrgState) {
    if let Err(e) = api.heartbeat(&state.device_id).await {
        eprintln!("[shield] heartbeat failed: {e}");
    }
    match api.get_shieldset(&state.policy_group).await {
        Ok(signed) if crate::Engine::from_yaml(&signed.yaml).is_ok() => {
            if let Err(e) = super::policy_cache::save(&signed) {
                eprintln!("[shield] could not cache org policy: {e}");
            }
        }
        Ok(_) => eprintln!("[shield] pulled org policy does not parse; keeping the last one"),
        Err(e) => eprintln!("[shield] policy refresh failed: {e}"),
    }
}

/// `--report-usage`.
pub async fn report() -> anyhow::Result<()> {
    let Some(state) = OrgState::load()? else { return Ok(()) };
    let Some(_lock) = Lock::take() else { return Ok(()) };
    let mut ledger = load_ledger();
    if ledger.since == 0 {
        ledger.since = now();
        save_ledger(&ledger);
    }
    let api = OrgApi::from_state(&state);
    if now().saturating_sub(ledger.checked_in) >= CHECK_IN_SECS {
        ledger.checked_in = now();
        save_ledger(&ledger);
        check_in(&api, &state).await;
    }
    tokio::time::sleep(SETTLE).await;

    let since = ledger.since.max(now().saturating_sub(MAX_ROW_AGE_SECS));
    let mut rows = Vec::new();
    let mut files = Vec::new();
    session_files(&home().join(".claude").join("projects"), 4, since, &mut files);
    for path in files.drain(..) {
        rows.extend(std::fs::read_to_string(&path).map(|t| claude_rows(&t)).unwrap_or_default());
    }
    session_files(&home().join(".codex").join("sessions"), 5, since, &mut files);
    for path in files {
        let session = path.file_stem().and_then(|s| s.to_str()).unwrap_or("session").to_string();
        rows.extend(std::fs::read_to_string(&path).map(|t| codex_rows(&session, &t)).unwrap_or_default());
    }
    let queue = file(QUEUE);
    let queued = queue.as_ref().and_then(|p| std::fs::read_to_string(p).ok()).unwrap_or_default();
    rows.extend(queued_rows(&queued));

    let todo = unsent(rows, &ledger, now());
    let routes = file(SESSIONS);
    let unnoted = Route::here(&state);
    let mut complete = true;
    let started = std::time::Instant::now();
    for row in todo {
        if started.elapsed() > UPLOAD_LIMIT {
            complete = false;
            break;
        }
        let mut body = serde_json::to_value(&row)?;
        let (routed, subscription) = routes
            .as_deref()
            .and_then(|d| load_route(d, &row.conversation_id))
            .unwrap_or(unnoted)
            .of(&row.agent);
        body["routed_through_gateway"] = json!(routed);
        body["own_subscription"] = json!(subscription);
        match api.post_usage(&state.device_id, &body).await {
            // The server refused this row's contents. Retrying cannot help.
            Ok(_) | Err(OrgApiError::Http { status: 400 | 422, .. }) => {
                ledger.sent.insert(row.usage_id, now());
            }
            Err(e) => {
                eprintln!("[shield] usage upload stopped: {e}");
                complete = false;
                break;
            }
        }
    }
    let keep = now().saturating_sub(LEDGER_KEEP_SECS);
    ledger.sent.retain(|_, at| *at >= keep);
    save_ledger(&ledger);
    if let Some(dir) = routes.as_deref() {
        forget_old_routes(dir);
    }
    if complete && !queued.is_empty() {
        // Keep anything a hook appended while we were uploading.
        if let Some(path) = queue {
            let current = std::fs::read_to_string(&path).unwrap_or_default();
            let rest = current.strip_prefix(queued.as_str()).unwrap_or("");
            let _ = super::write_private(&path, rest.as_bytes());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> OrgState {
        serde_json::from_value(json!({
            "smartflow_url": "https://devices.gw.example.com",
            "operator_url": "https://gw.example.com:444",
            "device_id": "d", "policy_group": "g", "enrolled_at": "", "platform": "macos",
            "device_name": "m", "device_fingerprint": "f"
        }))
        .unwrap()
    }

    #[test]
    fn claude_counts_a_message_once_with_cache_tokens() {
        let line = |uuid: &str, out: u64| {
            json!({
                "uuid": uuid, "sessionId": "s", "timestamp": "2026-12-28T10:00:00Z",
                "message": {"id": "msg_1", "model": "claude-sonnet-5", "usage": {
                    "input_tokens": 10, "output_tokens": out,
                    "cache_read_input_tokens": 500, "cache_creation_input_tokens": 70}}
            })
            .to_string()
        };
        let rows = claude_rows(&[line("a", 3), line("b", 40), line("c", 40)].join("\n"));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].usage_id, "claude:msg_1");
        assert_eq!(
            (rows[0].prompt_tokens, rows[0].completion_tokens, rows[0].cached_tokens, rows[0].cache_write_tokens),
            (10, 40, 500, 70)
        );
    }

    #[test]
    fn codex_ignores_repeats_and_splits_cached_input() {
        let count = |total: u64| {
            json!({"timestamp": "2026-12-28T10:00:00Z", "payload": {"type": "token_count", "info": {
                "total_token_usage": {"total_tokens": total},
                "last_token_usage": {"input_tokens": 100, "cached_input_tokens": 60, "output_tokens": 7}}}})
            .to_string()
        };
        let ctx = json!({"type": "turn_context", "payload": {"model": "gpt-5.6"}}).to_string();
        let rows = codex_rows("sess", &[ctx, count(107), count(107), count(214)].join("\n"));
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.model == "gpt-5.6" && r.prompt_tokens == 40 && r.cached_tokens == 60));
    }

    #[test]
    fn unsent_skips_history_and_sent_rows_without_a_row_limit() {
        let row = |id: usize, at: u64| Row {
            usage_id: format!("claude:{id}"),
            agent: "claude".into(),
            model: String::new(),
            prompt_tokens: 1,
            completion_tokens: 0,
            cached_tokens: 0,
            cache_write_tokens: 0,
            conversation_id: String::new(),
            cost_basis: "measured".into(),
            at,
        };
        let mut ledger = Ledger { since: 1000, ..Ledger::default() };
        for i in 0..50 {
            ledger.sent.insert(format!("claude:{i}"), 1001);
        }
        let mut rows: Vec<Row> = (0..60).map(|i| row(i, 1001)).collect();
        rows.push(row(99, 999));
        rows.push(row(98, 0));
        let todo = unsent(rows, &ledger, 1100);
        assert_eq!(todo.len(), 10);
        assert!(todo.iter().all(|r| r.at == 1001));
    }

    #[test]
    fn routed_means_this_gateway_only() {
        let s = state();
        assert!(is_gateway("https://devices.gw.example.com/anthropic", &s));
        assert!(is_gateway("https://GW.example.com:444/v1", &s));
        assert!(!is_gateway("https://smartflow.other.com", &s));
        assert!(!is_gateway("https://gw.example.com.evil.net", &s));
        assert!(codex_text_routed("[model_providers.sf]\nbase_url = \"https://gw.example.com:444/v1\"\n", &s));
        assert!(!codex_text_routed("# base_url = \"https://gw.example.com/v1\"\n", &s));
    }

    #[test]
    fn a_session_note_is_found_from_the_transcript_id() {
        let tmp = tempfile::tempdir().unwrap();
        let id = "019b1c2d-0000-7000-8000-00000000abcd";
        let via = Route { claude_routed: true, codex_routed: true, claude_subscription: false, codex_subscription: false };
        save_route(tmp.path(), id, via);
        assert_eq!(load_route(tmp.path(), id), Some(via));
        assert_eq!(load_route(tmp.path(), &format!("rollout-2026-12-28T10-00-00-{id}")), Some(via));
        assert_eq!(load_route(tmp.path(), "another-session"), None);
        // A session that changes route is noted again.
        let direct = Route { claude_routed: false, ..via };
        save_route(tmp.path(), id, direct);
        assert_eq!(load_route(tmp.path(), id).unwrap().of("claude"), (false, false));
        assert_eq!(via.of("cursor"), (false, false));
        for bad in ["", "../x", "a/b", "rollout-short", "rollout-\u{e9}"] {
            assert_eq!(session_key(bad), None, "{bad}");
        }
    }

    #[test]
    fn claude_url_prefers_managed_then_session_then_user_file() {
        let tmp = tempfile::tempdir().unwrap();
        let put = |name: &str, url: &str| {
            let p = tmp.path().join(name);
            std::fs::write(&p, json!({"env": {"ANTHROPIC_BASE_URL": url}}).to_string()).unwrap();
            p
        };
        let (managed, user, none) = (put("m", "https://m"), put("u", "https://u"), tmp.path().join("none"));
        let env = || Some("https://e".to_string());
        assert_eq!(claude_url(&managed, env(), &user).as_deref(), Some("https://m"));
        assert_eq!(claude_url(&none, env(), &user).as_deref(), Some("https://e"));
        assert_eq!(claude_url(&none, None, &user).as_deref(), Some("https://u"));
        assert_eq!(claude_url(&none, None, &none), None);
    }

    #[test]
    fn cursor_estimate_uses_the_prompt_and_generation() {
        let raw = json!({"generation_id": "g1", "conversation_id": "c", "model": "claude-opus-5"});
        let row = cursor_estimate(&raw, "12345", 5, 1).unwrap();
        assert_eq!((row.usage_id.as_str(), row.prompt_tokens, row.model.as_str()), ("cursor:g1", 2, "claude-opus-5"));
        assert_eq!(row.cost_basis, "estimate");
        assert!(cursor_estimate(&raw, "", 5, 1).is_none());
        // The same prompt sent twice is two sends.
        let bare = json!({});
        assert_ne!(cursor_estimate(&bare, "hi", 5, 1).unwrap().usage_id, cursor_estimate(&bare, "hi", 5, 2).unwrap().usage_id);
    }
}
