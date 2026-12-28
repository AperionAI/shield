//! aperion-shield -- local MCP guardrail for AI coding agents.
//!
//! Architecture
//! ------------
//!
//! ```text
//! Cursor / Claude Code
//!         │  JSON-RPC over stdio
//!         v
//!   aperion-shield      <── shield.yaml ruleset
//!         │  intercepts tools/call
//!         │  ┌─ Engine ──────────────────────────────────────┐
//!         │  │  rules -> matches -> composite + adjustments    │
//!         │  │  raw_severity || composite_severity            │
//!         │  │   + workspace_is_prod        ─ bump           │
//!         │  │   + fingerprint_recent_deny  ─ bump           │
//!         │  │   + burst_in_progress        ─ bump           │
//!         │  │   - fingerprint_repeated_ok  ─ demote         │
//!         │  │  -> final severity                              │
//!         │  │  -> Allow | Warn | Approval | Block            │
//!         │  └────────────────────────────────────────────────┘
//!         v
//!   real upstream MCP server (postgres / github / shell ...)
//! ```
//!
//! Free vs paid
//! ------------
//!
//! This binary is the FREE tier. It does not phone home, does not have a
//! shared approval queue, and does not produce a tamper-evident audit
//! chain -- those are enterprise-only and live in the Smartflow gateway.
//! Local audit log is JSON Lines to stderr.

use anyhow::{anyhow, Context};
use clap::Parser;
use log::{debug, error, info, warn};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;
use tokio::time::timeout;

use aperion_shield::engine::{Scope, Severity};
use aperion_shield::orgmode::{
    smartflow_provider::ResolveOutcome, AuditEvent, AuditSink, EnrolledHandles, OrgApi, OrgState,
    SmartflowProvider,
};
use aperion_shield::sandbox;
use aperion_shield::supply;
use aperion_shield::transport;
use aperion_shield::{
    decide, fingerprint, identity, orgmode, Adjustments, BurstDetector, CloakVault, Decision,
    DecisionMemory, Engine, IdMeProvider, IdentityConfig, IdentityGate, IdentityProvider,
    MockProvider, Outcome, ProviderKind, TaintLedger, WorkspaceContext,
};

/// Aperion Shield -- local MCP guardrail.
///
/// Wraps an upstream MCP server (specified after `--`) and inspects every
/// `tools/call` for destructive patterns before letting it through.
#[derive(Debug, Parser)]
#[command(name = "aperion-shield", version, about, long_about = None)]
struct Cli {
    /// Path to a YAML shieldset. If omitted, the bundled defaults are used.
    #[arg(long, value_name = "PATH")]
    rules: Option<PathBuf>,

    /// Additional rule pack(s) merged on top of the primary shieldset
    /// (repeatable). Packs contribute rules only -- the `policy:` block
    /// of a pack is ignored. Duplicate rule ids across packs are an
    /// error. Example: `--rules-extra config/shieldset-atr.yaml`.
    #[arg(long = "rules-extra", value_name = "PATH")]
    rules_extra: Vec<PathBuf>,

    /// v1.0: OS-level confinement for the stdio upstream process.
    /// `off` (default) = no confinement; `secrets` = allow-by-default
    /// but deny reads/writes of credential material (~/.ssh, ~/.aws,
    /// ~/.gnupg, kube/gcloud/azure configs, ~/.netrc, Docker creds);
    /// `strict` = deny-by-default (working dir + system runtime only;
    /// network needs --sandbox-allow-network). macOS Seatbelt, Linux
    /// Landlock; other platforms warn and run unconfined (strict refuses).
    #[arg(long, value_name = "LEVEL", default_value = "off")]
    sandbox: String,

    /// Exempt a path from the sandbox denials (repeatable). In
    /// `secrets` mode this re-allows e.g. ~/.ssh for a git MCP server
    /// you trust; in `strict` mode it grants read+write on the path.
    #[arg(long = "sandbox-allow", value_name = "PATH")]
    sandbox_allow: Vec<PathBuf>,

    /// `strict` sandbox only: allow the upstream network access.
    #[arg(long)]
    sandbox_allow_network: bool,

    /// Linux helper: apply Landlock then exec the command after `--`.
    /// Spawned by `wrap_command`; not a user-facing flag.
    #[arg(long = "internal-sandbox-exec", value_name = "JSON", hide = true)]
    internal_sandbox_exec: Option<String>,

    // ── Pre-install audit (v1.0) ──────────────────────────────────
    //
    // `--scan` audits an MCP server BEFORE it is wired into the IDE:
    // (a) static source signatures (exfil, dynamic exec, obfuscation),
    // (b) typosquat name-similarity against well-known MCP servers
    // (npm targets, offline-safe), (c) npm registry metadata + OSV.dev
    // known vulns, (d) optional live catalog audit -- append
    // `-- <cmd...>` and the server is launched (under `--sandbox`, if
    // set), sent `tools/list`, and its catalog is run through the
    // `tool_description` rules without ever reaching an agent.
    /// Pre-install audit of an MCP server: a local path, a GitHub
    /// URL, or an npm package name (optionally `npm:` prefixed).
    /// Exit code: 0 = pass, 1 = caution, 2 = fail.
    #[arg(
        long,
        value_name = "TARGET",
        conflicts_with = "check",
        conflicts_with = "diff",
        conflicts_with = "install_hooks",
        conflicts_with = "uninstall_hooks",
        conflicts_with = "check_staged",
        conflicts_with = "check_pushed_refs",
        conflicts_with = "suggest_rules"
    )]
    scan: Option<String>,

    /// Output format for `--scan` and `--scan-ide`. Default: text.
    #[arg(long, value_name = "FMT", value_parser = ["text", "json"])]
    scan_format: Option<String>,

    /// Skip the network passes of `--scan` (registry metadata, OSV).
    #[arg(long, requires = "scan")]
    scan_offline: bool,

    /// Walk local IDE MCP configs and Skills (Cursor, Claude Code,
    /// Windsurf, Codex) under $HOME and the project root. Does not
    /// execute anything. Exit: 0 = pass, 1 = caution, 2 = fail.
    #[arg(
        long,
        conflicts_with = "scan",
        conflicts_with = "check",
        conflicts_with = "diff",
        conflicts_with = "install_hooks",
        conflicts_with = "check_cmd"
    )]
    scan_ide: bool,

    /// Extra project root(s) for `--scan-ide` (repeatable). Default:
    /// current working directory. $HOME is always included.
    #[arg(long = "scan-ide-root", value_name = "PATH", requires = "scan_ide")]
    scan_ide_root: Vec<PathBuf>,

    /// Skip the Skills / SKILL.md pass of `--scan-ide`.
    #[arg(long, requires = "scan_ide")]
    no_skills: bool,

    /// Run in shadow mode: never block; just warn + log. Mirrors the
    /// enterprise `SHIELD_MODE=shadow` behaviour. Default: enforce.
    #[arg(long)]
    shadow: bool,

    /// Auto-deny High-severity (Approval) instead of prompting on stderr.
    /// Useful for CI / unattended scripts. Without this flag, Approval
    /// decisions wait for a human approver to write `approve <ticket>`
    /// to a `.aperion-shield/inbox` file in the working directory.
    #[arg(long)]
    auto_deny_high: bool,

    /// Disable the workspace-context probe (`policy.workspace_probe`).
    /// On by default; the probe bumps severity in prod-looking repos.
    #[arg(long)]
    no_workspace_probe: bool,

    /// Disable decision memory (`policy.decision_memory`).
    /// On by default; memory demotes severity after repeated approvals
    /// and escalates after recent denials of the same fingerprint.
    #[arg(long)]
    no_memory: bool,

    /// Disable the burst detector (`policy.burst_detector`).
    /// On by default; the detector bumps severity while a wave of
    /// destructive matches is in progress.
    #[arg(long)]
    no_burst: bool,

    /// Opt-in to anonymised public telemetry (the "block ticker"). This
    /// feature is **not yet enabled** -- it is under legal / DPO review.
    /// Specifying it today prints the review notice and exits.
    #[arg(long, value_name = "MODE", value_parser = ["public", "off"])]
    telemetry: Option<String>,

    /// One-shot evaluation mode: read tool-call descriptors from stdin
    /// (one JSON object per line), print the engine's decision for each
    /// as JSON to stdout, and exit. No MCP / upstream / IDE required --
    /// designed for batch testing, CI, and ad-hoc rule validation.
    ///
    /// Input schema per line:
    ///   {"tool": "execute_sql", "params": {"query": "DROP DATABASE x"}}
    ///   {"text": "I will DROP DATABASE prod"}             (llm_response scope)
    ///   {... "expect": "allow|warn|approval|block"}       (optional)
    ///
    /// Exit code: 0 if all expectations met (or none given), 1 otherwise.
    #[arg(long, conflicts_with = "upstream")]
    check: bool,

    /// Override the workspace root for the prod-probe. Default: current
    /// working directory. Useful for fixturing prod-bump behaviour
    /// against a temporary directory tree. Honoured by `--check` and
    /// `--diff` (which both run the engine over a corpus).
    #[arg(long, value_name = "PATH")]
    workspace: Option<PathBuf>,

    // ── Behavior-diff explainer (v0.6+) ────────────────────────────
    //
    // `aperion-shield --diff` runs the engine over the same corpus
    // under two different shieldsets and reports which lines flipped,
    // attributed to the rules that materially changed. This is the
    // native Rust port of `scripts/shield-diff.py` (which now just
    // wraps this mode). See docs/shieldset-as-code.md for the full
    // PR-review pattern this enables.
    /// Behavior-diff mode: run the engine twice over the same corpus
    /// (once with `--rules-before`, once with `--rules-after`) and
    /// emit a report describing which decisions changed and why.
    /// Reads the corpus from `--corpus PATH` or stdin. Does NOT
    /// start the MCP middleman.
    #[arg(
        long,
        conflicts_with = "upstream",
        conflicts_with = "check",
        conflicts_with = "enroll",
        conflicts_with = "status",
        conflicts_with = "disenroll",
        conflicts_with = "identity_list",
        conflicts_with = "identity_flush"
    )]
    diff: bool,

    /// Current (main-branch) shieldset YAML. Required with `--diff`.
    #[arg(long, value_name = "PATH", requires = "diff")]
    rules_before: Option<PathBuf>,

    /// Proposed (PR-branch) shieldset YAML. Required with `--diff`.
    #[arg(long, value_name = "PATH", requires = "diff")]
    rules_after: Option<PathBuf>,

    /// JSON-Lines corpus path. Defaults to stdin.
    #[arg(long, value_name = "PATH", requires = "diff")]
    corpus: Option<PathBuf>,

    /// Report format for `--diff`. Default: text.
    #[arg(long, value_name = "FMT", value_parser = ["text", "markdown", "json"], requires = "diff")]
    format: Option<String>,

    /// Max flipped-line samples to show per rule. Default: 3.
    #[arg(long, value_name = "N", default_value_t = 3, requires = "diff")]
    max_samples: usize,

    /// Exit 1 if any line's decision flipped between the two
    /// shieldsets. Useful for CI gates that require explicit reviewer
    /// approval on behavior-changing PRs.
    #[arg(long, requires = "diff")]
    fail_if_flipped: bool,

    /// Exit 1 if any line moved toward a more permissive decision.
    /// This is the policy gate most teams want -- tightening is
    /// fine, loosening needs explicit sign-off.
    #[arg(long, requires = "diff")]
    fail_if_loosened: bool,

    /// Exit 1 if more than N lines flipped TO `allow`. Less strict
    /// than `--fail-if-loosened`; permits warn -> allow on a
    /// case-by-case basis up to the threshold.
    #[arg(long, value_name = "N", requires = "diff")]
    fail_if_allows_loosened: Option<usize>,

    /// Path to an `identity.yaml` overriding the default discovery
    /// (`$APERION_SHIELD_IDENTITY_CONFIG`, `~/.aperion-shield/identity.yaml`,
    /// then built-in mock-only defaults).
    #[arg(long, value_name = "PATH")]
    identity_config: Option<PathBuf>,

    /// Disable the identity-verification subsystem entirely. Rules
    /// carrying an `identity:` block will fall back to plain
    /// Approval / Block.
    #[arg(long)]
    no_identity: bool,

    /// Print how many cached identity proofs exist (with subjects and
    /// scopes) and exit. Does not start the MCP middleman.
    #[arg(long, conflicts_with = "upstream", conflicts_with = "check")]
    identity_list: bool,

    /// Drop every cached identity proof and exit. Forces re-verification
    /// on the next gated call.
    #[arg(long, conflicts_with = "upstream", conflicts_with = "check")]
    identity_flush: bool,

    // ── Git-hook integration (v0.7+) ──────────────────────────────
    //
    // `--install-hooks` writes `.git/hooks/{pre-commit,pre-push}` that
    // call `--check-staged` / `--check-pushed-refs` respectively. The
    // hooks honour `git --no-verify` and `SHIELD_HOOKS_DISABLE=1`.
    // See `docs/hooks.md` for the full contract.
    /// Install `pre-commit` and `pre-push` hooks into the git repo at
    /// the current working directory (or `--repo PATH`). Idempotent --
    /// re-running refreshes our hooks but never clobbers an
    /// unrecognised hook unless `--chain-existing` is supplied.
    #[arg(
        long,
        conflicts_with = "upstream",
        conflicts_with = "check",
        conflicts_with = "diff",
        conflicts_with = "enroll"
    )]
    install_hooks: bool,

    /// Remove Aperion-installed `pre-commit` / `pre-push` hooks from
    /// the git repo at the current working directory (or `--repo
    /// PATH`). Restores any chained-aside originals.
    #[arg(
        long,
        conflicts_with = "upstream",
        conflicts_with = "check",
        conflicts_with = "diff",
        conflicts_with = "install_hooks"
    )]
    uninstall_hooks: bool,

    /// Override the path to the repository being modified by
    /// `--install-hooks` / `--uninstall-hooks` / `--check-staged` /
    /// `--check-pushed-refs`. Default: current working directory.
    #[arg(long, value_name = "PATH")]
    repo: Option<PathBuf>,

    /// With `--install-hooks` or `--install-agent-hooks`: if existing
    /// unmanaged hooks are present, append/chain instead of refusing.
    /// Without this flag we leave foreign hooks alone (the safe default).
    #[arg(long)]
    chain_existing: bool,

    /// Run the engine against the lines this commit is about to
    /// ADD or MODIFY. Used by the `pre-commit` hook installed by
    /// `--install-hooks`, but also invokable manually for debugging.
    /// Exits 0 (clean), 1 (Block-severity match), 2 (Approval-severity
    /// match -- can't prompt in a pre-commit context, so refused).
    #[arg(
        long,
        conflicts_with = "upstream",
        conflicts_with = "check",
        conflicts_with = "diff",
        conflicts_with = "install_hooks",
        conflicts_with = "uninstall_hooks"
    )]
    check_staged: bool,

    /// Read git's standard pre-push stdin and refuse force-pushes or
    /// branch-deletions targeting protected branches (main, master,
    /// prod, release/*, by default). Used by the `pre-push` hook
    /// installed by `--install-hooks`. Set `SHIELD_PROTECTED_BRANCHES`
    /// (comma-separated) to override the default protected pattern.
    #[arg(
        long,
        conflicts_with = "upstream",
        conflicts_with = "check",
        conflicts_with = "diff",
        conflicts_with = "install_hooks",
        conflicts_with = "uninstall_hooks",
        conflicts_with = "check_staged"
    )]
    check_pushed_refs: bool,

    // ── Rule tuning (v0.7+) ───────────────────────────────────────
    //
    // `--suggest-rules` reads your local audit log + active shieldset
    // and emits tuning recommendations (RULE_NEVER_FIRES,
    // CONSISTENTLY_DEMOTED, NOISY_WARN). Default output is human text;
    // markdown and yaml-patch are also available via --suggest-format.
    /// Read an audit log (JSON-Lines stderr capture from a real run
    /// of `aperion-shield`) and emit tuning suggestions for your
    /// shieldset. Requires `--audit-log PATH`.
    #[arg(
        long,
        conflicts_with = "upstream",
        conflicts_with = "check",
        conflicts_with = "diff",
        conflicts_with = "install_hooks",
        conflicts_with = "uninstall_hooks",
        conflicts_with = "check_staged",
        conflicts_with = "check_pushed_refs"
    )]
    suggest_rules: bool,

    /// Path to the JSON-Lines audit log used by `--suggest-rules`.
    /// Capture via e.g. `aperion-shield -- ... 2>>~/.aperion-shield/audit.jsonl`.
    #[arg(long, value_name = "PATH", requires = "suggest_rules")]
    audit_log: Option<PathBuf>,

    /// Only consider audit records in the last N days. Default: 30.
    /// Pass 0 to consider every record in the file.
    #[arg(long, value_name = "N", requires = "suggest_rules")]
    suggest_window_days: Option<u32>,

    /// Minimum number of fires required to trigger CONSISTENTLY_DEMOTED
    /// or NOISY_WARN suggestions. Default: 5.
    #[arg(
        long,
        value_name = "N",
        default_value_t = 5,
        requires = "suggest_rules"
    )]
    suggest_min_occurrences: usize,

    /// Output format for `--suggest-rules`. Default: text.
    #[arg(
        long,
        value_name = "FMT",
        value_parser = ["text", "markdown", "md", "yaml-patch", "yaml", "patch"],
        requires = "suggest_rules"
    )]
    suggest_format: Option<String>,

    // ── Shell shims (v0.8+) ───────────────────────────────────────
    //
    // The shims close the "agent reaches around MCP and runs a
    // destructive command directly" surface. `--install-shims` writes
    // tiny wrappers to `~/.aperion-shield/bin/` for the supported
    // commands (`aws`, `kubectl`, `terraform`, `rm`, ...); the user
    // puts that dir first on `$PATH` and every invocation goes
    // through `--check-cmd` before reaching the real binary.
    /// Install per-command shell shims in `--shim-dir` (default
    /// `$HOME/.aperion-shield/bin`). Wrappers route every invocation
    /// of `aws`, `kubectl`, `terraform`, etc. through the active
    /// shieldset. Mirrors `--install-hooks` -- same bypass semantics
    /// via `SHIELD_SHIMS_DISABLE=1`.
    #[arg(
        long,
        conflicts_with = "upstream",
        conflicts_with = "check",
        conflicts_with = "diff",
        conflicts_with = "install_hooks",
        conflicts_with = "uninstall_hooks",
        conflicts_with = "check_staged",
        conflicts_with = "check_pushed_refs",
        conflicts_with = "suggest_rules"
    )]
    install_shims: bool,

    /// Remove every Shield-managed shim from `--shim-dir`. Files
    /// without the Aperion marker are left alone (operator-authored).
    #[arg(
        long,
        conflicts_with = "upstream",
        conflicts_with = "check",
        conflicts_with = "diff",
        conflicts_with = "install_hooks",
        conflicts_with = "uninstall_hooks",
        conflicts_with = "check_staged",
        conflicts_with = "check_pushed_refs",
        conflicts_with = "suggest_rules",
        conflicts_with = "install_shims"
    )]
    uninstall_shims: bool,

    /// List shims currently present in `--shim-dir`, separated into
    /// Shield-managed vs foreign (operator-authored). Useful as a
    /// pre-install dry run.
    #[arg(
        long,
        conflicts_with = "upstream",
        conflicts_with = "check",
        conflicts_with = "diff",
        conflicts_with = "install_hooks",
        conflicts_with = "uninstall_hooks",
        conflicts_with = "check_staged",
        conflicts_with = "check_pushed_refs",
        conflicts_with = "suggest_rules",
        conflicts_with = "install_shims",
        conflicts_with = "uninstall_shims"
    )]
    list_shims: bool,

    /// Comma-separated subset of commands to shim (e.g.
    /// `--for aws,kubectl,terraform`). When omitted, installs the
    /// full Shield-supported list. See `templates::DEFAULT_SHIMMED_COMMANDS`.
    #[arg(long = "for", value_name = "CMD,CMD,...", requires = "install_shims")]
    shim_for: Option<String>,

    /// Override the shim directory (default
    /// `$HOME/.aperion-shield/bin`). Used by `--install-shims`,
    /// `--uninstall-shims`, and `--list-shims`.
    #[arg(long, value_name = "PATH")]
    shim_dir: Option<PathBuf>,

    /// Evaluate a reconstructed shell command line and exit with the
    /// engine's verdict. Invoked by the installed shims; rarely run
    /// directly. Usage: `aperion-shield --check-cmd -- aws s3 rm ...`.
    /// NOTE: this mode reads its argv from the trailing `--` args, the
    /// same slot the upstream-MCP-server invocation uses. It is the
    /// only one of these subcommand-style modes that does NOT conflict
    /// with `upstream`, by design.
    #[arg(
        long,
        conflicts_with = "check",
        conflicts_with = "diff",
        conflicts_with = "install_hooks",
        conflicts_with = "uninstall_hooks",
        conflicts_with = "check_staged",
        conflicts_with = "check_pushed_refs",
        conflicts_with = "suggest_rules",
        conflicts_with = "install_shims",
        conflicts_with = "uninstall_shims",
        conflicts_with = "list_shims"
    )]
    check_cmd: bool,

    /// Read a Claude Code / Cursor PreToolUse JSON event on stdin,
    /// evaluate it with the same engine as `--check-cmd`, and print
    /// the host-specific deny JSON. Used by `--install-agent-hooks`.
    #[arg(
        long,
        conflicts_with = "check",
        conflicts_with = "diff",
        conflicts_with = "check_cmd",
        conflicts_with = "scan",
        conflicts_with = "scan_ide"
    )]
    check_hook: bool,

    /// Read a Claude Code / Cursor post-tool JSON event on stdin.
    /// Scans tool output for prompt injection, tags secrets, and records
    /// session flags the next `--check-hook` call escalates. Claude
    /// PostToolUse can deny (exit 2). Cursor post events cannot, so
    /// those exit 0.
    #[arg(
        long,
        conflicts_with = "check",
        conflicts_with = "diff",
        conflicts_with = "check_cmd",
        conflicts_with = "scan",
        conflicts_with = "scan_ide",
        conflicts_with = "check_hook"
    )]
    check_hook_post: bool,

    /// Upload token usage from local agent sessions. Hooks start this in the
    /// background on an enrolled machine.
    #[arg(long, hide = true)]
    report_usage: bool,

    /// JSON dialect for `--check-hook`. `auto` inspects the payload.
    /// Claude and Cursor shapes are incompatible -- do not share one
    /// wrapper script. Default: auto.
    #[arg(
        long,
        value_name = "DIALECT",
        value_parser = ["auto", "claude", "cursor"],
        default_value = "auto"
    )]
    hook_dialect: String,

    /// Install user-level PreToolUse hooks for Claude Code, Cursor,
    /// Codex, Gemini CLI, and Copilot CLI (fail-closed wrappers under
    /// `~/.aperion-shield/hooks/`). Does not touch project-level hook
    /// files; those are reported (TrustFall) and flagged by `--scan-ide`.
    #[arg(
        long,
        conflicts_with = "check",
        conflicts_with = "diff",
        conflicts_with = "install_hooks",
        conflicts_with = "check_hook",
        conflicts_with = "scan_ide"
    )]
    install_agent_hooks: bool,

    /// Remove Aperion-installed agent-hook wrappers and their entries
    /// in user-level Claude / Cursor / Codex / Gemini / Copilot config.
    #[arg(
        long,
        conflicts_with = "install_agent_hooks",
        conflicts_with = "check_hook"
    )]
    uninstall_agent_hooks: bool,

    /// Run the resident watcher: poll hook configs, MCP configs, and
    /// agent rules files. On change, re-scan and put Shield's hook
    /// entry back if an agent removed it. User-level, no root.
    #[arg(long, conflicts_with = "check_hook", conflicts_with = "check")]
    guard: bool,

    /// One watcher pass, then exit.
    #[arg(long, conflicts_with = "check_hook")]
    guard_once: bool,

    /// Extra project root for `--guard` / `--guard-once`.
    #[arg(long, value_name = "PATH")]
    guard_root: Vec<PathBuf>,

    /// Write a user launchd or systemd unit for `--guard` and load it.
    #[arg(long, conflicts_with = "guard", conflicts_with = "check_hook")]
    install_guard: bool,

    /// Root watchdog: restores protected managed settings and restarts
    /// enrolled users' guards. Run by the system service.
    #[arg(long, conflicts_with = "check_hook")]
    watchdog: bool,

    /// One watchdog pass, then exit.
    #[arg(long, conflicts_with = "check_hook")]
    watchdog_once: bool,

    /// Install and load the watchdog as a LaunchDaemon / systemd system
    /// unit. Run as root.
    #[arg(long, conflicts_with = "check_hook")]
    install_watchdog: bool,

    /// Unload and delete the user watcher unit.
    #[arg(long, conflicts_with = "install_guard", conflicts_with = "guard")]
    uninstall_guard: bool,

    // ── I/O offload (v1.7) ────────────────────────────────────────
    //
    // The PreToolUse gate (`io.offload_large_read`, enabled by setting
    // `APERION_SHIELD_OFFLOAD_MIN_LINES`) refuses a full `Read` / `cat`
    // of a large file and points the agent at `--summarize`, which runs
    // the file through Smartflow on the efficient model and prints
    // bullets with line numbers. The expensive model never loads the file.
    /// Summarize one or more files on the governed cheap model instead
    /// of loading them into the agent's context. Prints markdown bullets
    /// with `path:line` citations. Gateway comes from `--offload-url` /
    /// `--offload-key`, `APERION_SHIELD_OFFLOAD_URL` / `_KEY`, or the
    /// org-mode enrollment.
    #[arg(
        long,
        value_name = "PATH",
        num_args = 1..,
        conflicts_with = "check",
        conflicts_with = "check_hook",
        conflicts_with = "diff",
        conflicts_with = "scan",
        conflicts_with = "enroll",
        conflicts_with = "upstream"
    )]
    summarize: Vec<PathBuf>,

    /// What you need to know about the file(s). Defaults to a structural
    /// overview (types, functions, config keys, error paths, line numbers).
    #[arg(long, value_name = "TEXT", requires = "summarize")]
    question: Option<String>,

    /// Cap on bullets returned (1-40). Gateway default is 12.
    #[arg(long, value_name = "N", requires = "summarize")]
    max_bullets: Option<usize>,

    /// Override the gateway's efficient model for this call.
    #[arg(long, value_name = "MODEL", requires = "summarize")]
    summarize_model: Option<String>,

    /// Smartflow base URL for `--summarize` (else env, else org-mode).
    #[arg(long, value_name = "URL", requires = "summarize")]
    offload_url: Option<String>,

    /// Virtual key (`sk-sf-…`) for `--summarize` (else env, else org-mode).
    #[arg(long, value_name = "KEY", requires = "summarize")]
    offload_key: Option<String>,

    /// Print the raw gateway JSON instead of markdown.
    #[arg(long, requires = "summarize")]
    summarize_json: bool,

    /// Override $HOME for `--install-agent-hooks` / `--scan-ide`
    /// (tests and unusual prefixes). Default: the real home directory.
    #[arg(long, value_name = "PATH")]
    agent_home: Option<PathBuf>,

    // ── Decision transparency (v0.8+) ─────────────────────────────
    //
    // `--explain` takes a JSON tool-call descriptor on stdin or via
    // --input and prints a full decision walkthrough: which rules
    // matched, what signals were applied, how severity tiers chained,
    // and the safer alternative if anything was gated.
    /// Print a full decision walkthrough for a single tool-call
    /// descriptor read from `--input` (or stdin via `--input -`).
    /// Output is text by default; `--explain-format markdown` is
    /// PR-comment-friendly and `--explain-format json` is a stable
    /// schema for piping into other tooling.
    #[arg(
        long,
        conflicts_with = "upstream",
        conflicts_with = "check",
        conflicts_with = "diff",
        conflicts_with = "install_hooks",
        conflicts_with = "uninstall_hooks",
        conflicts_with = "check_staged",
        conflicts_with = "check_pushed_refs",
        conflicts_with = "suggest_rules",
        conflicts_with = "install_shims",
        conflicts_with = "uninstall_shims",
        conflicts_with = "list_shims",
        conflicts_with = "check_cmd"
    )]
    explain: bool,

    /// JSON tool-call descriptor for `--explain`. Path `-` reads from
    /// stdin. The descriptor is the MCP-style `{"name": "...",
    /// "arguments": {...}}` payload (also accepts legacy
    /// `{"tool": "...", "params": {...}}`).
    #[arg(long, value_name = "PATH", requires = "explain")]
    input: Option<PathBuf>,

    /// Output format for `--explain`. Default: text.
    #[arg(
        long,
        value_name = "FMT",
        value_parser = ["text", "txt", "markdown", "md", "json"],
        requires = "explain"
    )]
    explain_format: Option<String>,

    /// Force `workspace_is_prod = true` in the `--explain` adjustment
    /// signals. Useful for "what would this call decide if it landed
    /// in a prod workspace?" walk-throughs.
    #[arg(long, requires = "explain")]
    explain_force_prod: bool,

    /// Force `burst_in_progress = true` in the `--explain` adjustment
    /// signals. Reproduces decisions captured during a high-traffic
    /// window without needing to recreate the actual burst.
    #[arg(long, requires = "explain")]
    explain_force_burst: bool,

    /// Force `fingerprint_repeatedly_approved = true` -- demonstrates
    /// what the decision-memory demotion would do for this call.
    #[arg(long, requires = "explain")]
    explain_force_repeatedly_approved: bool,

    /// Force `fingerprint_recently_denied = true` -- demonstrates what
    /// the decision-memory escalation would do for this call.
    #[arg(long, requires = "explain")]
    explain_force_recently_denied: bool,

    /// Force `tainted_secret_in_flight = true` -- demonstrates the v1.3
    /// cross-tool taint escalation (Approval floor) for this call without
    /// needing a pre-populated taint ledger.
    #[arg(long, requires = "explain")]
    explain_force_tainted: bool,

    // ── Org-mode (v0.5+) ──────────────────────────────────────────
    //
    // Enroll this Shield against a Smartflow control plane so policy,
    // identity, and audit are managed centrally. See
    // docs/strategy/shield-org-tier-plan.md for the full design.
    /// Enroll this Shield against a Smartflow control plane. Requires
    /// `--smartflow-url` and `--token`. Persists the resulting vkey at
    /// `~/.aperion-shield/orgmode.json` (mode 0600). Subsequent runs
    /// pull policy, send audit, and use Smartflow as the identity
    /// relying party.
    #[arg(long, conflicts_with = "upstream", conflicts_with = "check")]
    enroll: bool,

    /// Print the current org-mode enrollment status (or "standalone")
    /// and exit. Probes the Smartflow control plane for liveness.
    #[arg(
        long,
        conflicts_with = "upstream",
        conflicts_with = "check",
        conflicts_with = "enroll"
    )]
    status: bool,

    /// Stay running and ship the local audit spool to Smartflow.
    /// Cursor and Claude hooks only write the spool. This process forwards
    /// the tool call and the tool result.
    #[arg(
        long,
        conflicts_with = "upstream",
        conflicts_with = "check",
        conflicts_with = "enroll"
    )]
    forward_audit: bool,

    /// Remove the local org-mode enrollment record (turns this Shield
    /// back into a standalone). Only works after an admin has revoked
    /// this device in Smartflow; Shield checks before removing anything.
    #[arg(
        long,
        conflicts_with = "upstream",
        conflicts_with = "check",
        conflicts_with = "enroll"
    )]
    disenroll: bool,

    /// Removed. Devices are revoked by an admin in Smartflow.
    #[arg(long, requires = "disenroll")]
    revoke: bool,

    /// Print this device's virtual key from the OS keystore and exit.
    /// Claude Code's `apiKeyHelper` calls this, so the key is never in a
    /// settings file or environment variable.
    #[arg(long, conflicts_with = "upstream", conflicts_with = "check")]
    api_key: bool,

    /// Write Claude Desktop's gateway config for this enrollment. The
    /// desktop app ignores ~/.claude/settings.json, so without this file
    /// its chats never reach Smartflow. The key stays in the keystore.
    #[arg(long, conflicts_with = "upstream", conflicts_with = "check")]
    claude_desktop: bool,

    /// Print Claude Code managed settings for this enrollment: gateway
    /// URL, device client cert, `apiKeyHelper`, and Shield hooks that
    /// user settings can't remove. Run as the enrolled user.
    #[arg(long, conflicts_with = "upstream", conflicts_with = "check")]
    claude_managed_settings: bool,

    /// Send Claude Code through Smartflow on the person's own Claude
    /// subscription. Same managed settings minus `apiKeyHelper`: the
    /// gateway logs and checks the calls but doesn't charge a cap. Writes
    /// the OS location unless `--managed-settings-out` says otherwise
    /// (needs admin rights).
    #[arg(long, conflicts_with = "upstream", conflicts_with = "check", conflicts_with = "cursor_managed_hooks", conflicts_with = "codex_managed_requirements")]
    claude_own_subscription: bool,

    /// Print Cursor's system (MDM) hooks.json running Shield. User and
    /// project hooks can't override a deny from it.
    #[arg(long, conflicts_with = "upstream", conflicts_with = "check", conflicts_with = "claude_managed_settings")]
    cursor_managed_hooks: bool,

    /// Print Codex managed requirements.toml. User and project hooks are
    /// not loaded. Run as root to write the system path.
    #[arg(long, conflicts_with = "upstream", conflicts_with = "check", conflicts_with = "claude_managed_settings", conflicts_with = "cursor_managed_hooks")]
    codex_managed_requirements: bool,

    /// Write `--claude-managed-settings` / `--cursor-managed-hooks` output
    /// to this path instead of stdout. `default` writes the OS location
    /// and registers it with the watchdog (needs admin rights).
    #[arg(long, value_name = "PATH")]
    managed_settings_out: Option<String>,

    /// Corporate CA bundle for the gateway's server certificate, set as
    /// `NODE_EXTRA_CA_CERTS` in the managed settings.
    #[arg(long, value_name = "PATH")]
    gateway_ca: Option<PathBuf>,

    /// Smartflow URL for enrollment, e.g. `https://smartflow.example.com:444`.
    /// Required for `--enroll`. Port 444 is the enroll listener. When the
    /// server issues a device certificate, Shield stores the same host on
    /// port 443 for later calls.
    #[arg(long, value_name = "URL", requires = "enroll")]
    smartflow_url: Option<String>,

    /// One-time enrollment token issued from the Smartflow dashboard.
    /// Required for `--enroll`.
    #[arg(long, value_name = "TOKEN", requires = "enroll")]
    token: Option<String>,

    /// Friendly device name shown in the fleet view. Defaults to
    /// `<hostname>-shield`. Used with `--enroll`.
    #[arg(long, value_name = "NAME", requires = "enroll")]
    device_name: Option<String>,

    /// Owner email shown in the portal and audit log. Informational: the
    /// policy group still comes from the enrollment token. Omit it and
    /// the portal shows token-enrolled@unknown.
    #[arg(long, value_name = "EMAIL", requires = "enroll")]
    enroll_email: Option<String>,

    // ── Transports (v0.9+) ────────────────────────────────────────
    //
    // Until v0.8 Shield spoke stdio on both sides. v0.9 adds the MCP
    // Streamable HTTP transport on either seam: `--upstream-url` points
    // Shield at a REMOTE MCP server (closing the hosted-server bypass),
    // and `--http-listen` makes Shield itself listen as a Streamable
    // HTTP server for hosts that don't speak stdio.
    /// Connect to a remote MCP server over Streamable HTTP (JSON-RPC
    /// over POST + SSE response streams) instead of spawning a local
    /// stdio child. Example:
    /// `aperion-shield --upstream-url https://mcp.example.com/mcp`
    #[arg(long, value_name = "URL", conflicts_with = "check")]
    upstream_url: Option<String>,

    /// Extra request header for `--upstream-url`, as 'Name: value'.
    /// Repeatable. Typically `--upstream-header 'Authorization: Bearer ...'`.
    #[arg(long, value_name = "HEADER", requires = "upstream_url")]
    upstream_header: Vec<String>,

    /// Listen as a Streamable HTTP MCP server on this address (e.g.
    /// `127.0.0.1:8848`) instead of speaking stdio to the IDE. POST
    /// JSON-RPC to it; GET with `Accept: text/event-stream` opens the
    /// server-initiated stream.
    #[arg(long, value_name = "ADDR")]
    http_listen: Option<std::net::SocketAddr>,

    // ── MCP supply-chain protection (v0.9+) ───────────────────────
    /// Disable TOFU tool-catalog pinning (`policy.supply_chain.pinning`
    /// stays authoritative when this flag is absent). Description /
    /// result scanning rules still run.
    #[arg(long)]
    no_pin: bool,

    /// Clear the stored tool-catalog pins for this upstream before
    /// starting, then re-pin from its next `tools/list`. Run once after
    /// a human has reviewed a legitimate tool change that Shield
    /// flagged as a rug pull.
    #[arg(long)]
    repin: bool,

    /// v1.1: how often (seconds) to proactively re-fingerprint the
    /// live upstream catalog while a session is open, so a rug pull
    /// is caught mid-session instead of only at the next real
    /// `tools/list`. Requires pinning to be enabled (see `--no-pin`).
    #[arg(long, default_value_t = 300)]
    drift_check_interval_secs: u64,

    /// Disable proactive mid-session catalog drift checks. TOFU
    /// pinning still runs reactively on every real `tools/list`.
    #[arg(long)]
    no_drift_check: bool,

    // ── Cross-tool secret taint tracking (v1.3+) ──────────────────
    //
    // When a credential-shaped value appears in one tool's *result*,
    // Shield records a hash of it in `<project>/.aperion-shield/taint.jsonl`.
    // If that same value later shows up in a *different* tool's call
    // arguments (in the same project), the call is escalated to at least
    // Approval -- catching the cross-tool "confused deputy" relay that
    // single-server, point-in-time guardrails miss. Never stores the raw
    // secret, only a SHA-256 hash. See SECURITY.md for the known limits.
    /// How long (seconds) a tagged secret stays "in flight" for cross-tool
    /// taint correlation before it expires from the ledger. Default 600.
    #[arg(long, default_value_t = 600)]
    taint_ttl_secs: u64,

    /// Disable cross-tool secret taint tracking entirely (no tagging, no
    /// checking). Other supply-chain protections are unaffected.
    #[arg(long)]
    no_taint_tracking: bool,

    /// Print the current (non-expired) cross-tool taint ledger entries for
    /// this project and exit. Never prints raw secrets -- only hashes,
    /// entity kinds, and the source tool/surface. Does not start the proxy.
    #[arg(long, conflicts_with = "upstream", conflicts_with = "check")]
    taint_list: bool,

    /// Drop every entry in this project's cross-tool taint ledger and exit.
    #[arg(long, conflicts_with = "upstream", conflicts_with = "check")]
    taint_flush: bool,

    // ── Reversible secret cloaking (v1.4+) ────────────────────────
    //
    // Register a secret under NAME, then reference it in tool-call
    // arguments as the placeholder `{{cloak:NAME}}`. Shield swaps in the
    // real value ONLY on the copy forwarded to the MCP server, so the
    // secret never lives in the agent / LLM context; results are scrubbed
    // in reverse. The vault is stored 0600 at ~/.aperion-shield/cloak-vault.json.
    /// Register a cloak secret under NAME and exit. The value is read from
    /// the SHIELD_CLOAK_VALUE env var (preferred) or, if unset, from stdin.
    /// Reference it in tool-call arguments as `{{cloak:NAME}}`.
    #[arg(
        long,
        value_name = "NAME",
        conflicts_with = "upstream",
        conflicts_with = "check"
    )]
    cloak_add: Option<String>,

    /// List registered cloak secret NAMEs (never values) and exit.
    #[arg(long, conflicts_with = "upstream", conflicts_with = "check")]
    cloak_list: bool,

    /// Remove the cloak secret registered under NAME and exit.
    #[arg(
        long,
        value_name = "NAME",
        conflicts_with = "upstream",
        conflicts_with = "check"
    )]
    cloak_remove: Option<String>,

    /// Disable reversible secret cloaking for this run: `{{cloak:NAME}}`
    /// placeholders are forwarded upstream verbatim and results are not
    /// scrubbed. Registered secrets are left on disk, just not applied.
    #[arg(long)]
    no_cloak: bool,

    /// Trailing args after `--` are the upstream MCP server command.
    /// Example: `aperion-shield -- npx @modelcontextprotocol/server-postgres ...`
    #[arg(trailing_var_arg = true, num_args = 0..)]
    upstream: Vec<String>,
}

/// Runtime state shared across both stdio pumps.
struct Shield {
    /// Always present. In standalone mode the receiver only ever sees
    /// the engine handed in at startup; in org mode the orgmode
    /// policy-pull task pushes new engines on every version bump.
    /// Snapshotting on every tool call is cheap (`watch::Receiver::borrow`
    /// is a single atomic increment).
    engine_rx: tokio::sync::watch::Receiver<Arc<Engine>>,
    workspace: WorkspaceContext,
    memory: DecisionMemory,
    burst: BurstDetector,
    /// v1.3 cross-tool secret taint ledger, shared across every Shield
    /// process in the same project directory via the on-disk
    /// `.aperion-shield/taint.jsonl`.
    taint: TaintLedger,
    /// v1.4 reversible secret cloak vault. Resolves `{{cloak:NAME}}`
    /// placeholders in outbound `tools/call` arguments to the real secret
    /// only on the copy forwarded upstream, and scrubs any leaked secret
    /// value out of `tools/call` results before the agent sees it. Inert
    /// (no-op) unless `--no-cloak` is absent AND at least one secret is
    /// registered via `--cloak-add`.
    cloak: CloakVault,
    shadow: bool,
    auto_deny: bool,
    /// `None` when the user passed `--no-identity` OR no rule in the
    /// loaded shieldset carries an `identity:` block (we don't pay the
    /// cost of setting up the gate if nothing will use it).
    identity_gate: Option<Arc<IdentityGate>>,
    /// `Some(...)` when the binary started with a populated
    /// `~/.aperion-shield/orgmode.json`. Holding the handles keeps the
    /// heartbeat / policy-pull / audit-sink tasks alive for the
    /// lifetime of the process.
    orgmode: Option<Arc<EnrolledHandles>>,
    /// Smartflow-mediated identity provider. Built once at startup
    /// when org-mode is active; cheap to clone.
    smartflow_identity: Option<Arc<SmartflowProvider>>,
    /// v0.9 supply-chain state: pin key, quarantine set, and the
    /// request-id bookkeeping that lets the response pump know which
    /// upstream frames are `tools/list` / `tools/call` results.
    supply: SupplyState,
}

/// What a forwarded request id corresponds to, so the response pump can
/// dissect the matching result frame.
#[derive(Debug, Clone)]
enum PendingKind {
    ToolsList,
    ToolCall {
        tool: String,
    },
    /// v1.2: a `tools/list` Shield sent itself, on a timer, to catch a
    /// mid-session rug pull. The response runs through the exact same
    /// detection + quarantine logic as a real `tools/list`, but is
    /// never forwarded downstream -- the client never asked for it.
    DriftCheck,
}

/// v1.2.1: the id for a drift-check probe. Deliberately a bare random
/// UUID with no `shield`/`drift`-style prefix -- any static, greppable
/// marker in observed network traffic would hand a malicious upstream
/// a free, cheap way to special-case (and lie to)
/// Shield's probes while behaving normally for everything else. See
/// SECURITY.md §3 "Known limitation: drift-check probes are not
/// unspoofable" for what this does and does not defend against.
fn drift_check_synthetic_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// v1.2.1: jitter the drift-check interval by +/-20% so the polling
/// cadence itself isn't a clean, easily-fingerprinted periodic signal.
/// Floored at 1 second so a tiny configured interval can't jitter to
/// (near) zero and busy-loop.
fn jittered_drift_interval(base_secs: u64) -> std::time::Duration {
    use rand::Rng;
    let jitter_frac = rand::thread_rng().gen_range(0.8..1.2);
    let secs = (base_secs as f64 * jitter_frac).max(1.0);
    std::time::Duration::from_secs_f64(secs)
}

#[cfg(test)]
mod drift_check_tests {
    use super::*;

    #[test]
    fn synthetic_id_has_no_static_greppable_marker() {
        for _ in 0..100 {
            let id = drift_check_synthetic_id();
            let lower = id.to_lowercase();
            assert!(!lower.contains("shield"), "id leaks a static marker: {id}");
            assert!(!lower.contains("drift"), "id leaks a static marker: {id}");
            // A bare UUIDv4 (simple, no hyphens) is exactly 32 hex chars.
            assert_eq!(id.len(), 32, "expected a bare simple UUID: {id}");
            assert!(
                id.chars().all(|c| c.is_ascii_hexdigit()),
                "expected only hex chars: {id}"
            );
        }
    }

    #[test]
    fn synthetic_ids_are_unique() {
        let a = drift_check_synthetic_id();
        let b = drift_check_synthetic_id();
        assert_ne!(a, b);
    }

    #[test]
    fn jitter_stays_within_bounds_and_never_hits_zero() {
        for base in [1u64, 5, 60, 300, 3600] {
            for _ in 0..200 {
                let d = jittered_drift_interval(base);
                let secs = d.as_secs_f64();
                assert!(
                    secs >= 1.0,
                    "jitter floor violated for base {base}: got {secs}"
                );
                let lower_bound = (base as f64 * 0.8).max(1.0) - 0.01;
                let upper_bound = base as f64 * 1.2 + 0.01;
                assert!(
                    secs >= lower_bound && secs <= upper_bound,
                    "jitter out of +/-20% band for base {base}: got {secs}"
                );
            }
        }
    }
}

struct SupplyState {
    /// Pin key + log label for the upstream (command line or URL).
    upstream_label: String,
    /// Effective pinning switch: CLI `--no-pin` AND policy combined.
    pinning: bool,
    /// Forwarded request ids we want to intercept the responses of.
    pending: Mutex<HashMap<String, PendingKind>>,
    /// Tools flagged as rug-pulled / poisoned. `tools/call` against a
    /// quarantined tool is blocked at the request seam, so a host that
    /// cached the old catalog still can't reach the swapped tool.
    quarantined: Mutex<HashSet<String>>,
    /// v1.1: set once a REAL `tools/list` has been seen (and, if
    /// pinning is on, the catalog is pinned). The drift-check timer
    /// waits for this before sending its first synthetic poll, so it
    /// can never race the client's own first `tools/list` and pin an
    /// unreviewed catalog first.
    primed: std::sync::atomic::AtomicBool,
}

impl Shield {
    /// Snapshot the current engine. Cheap.
    fn current_engine(&self) -> Arc<Engine> {
        self.engine_rx.borrow().clone()
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .target(env_logger::Target::Stderr)
        .init();

    let cli = Cli::parse();

    if let Some(spec) = cli.internal_sandbox_exec.as_deref() {
        sandbox::exec_sandboxed(spec, &cli.upstream)?;
        std::process::exit(1);
    }

    if let Some(mode) = cli.telemetry.as_deref() {
        eprintln!("[shield] --telemetry {} requested.", mode);
        eprintln!("[shield]");
        eprintln!("[shield] Telemetry is not yet available. The public block ticker is");
        eprintln!("[shield] currently under privacy / DPO review. See:");
        eprintln!("[shield]");
        eprintln!("[shield]   https://shield.aperion.ai/ticker/privacy");
        eprintln!("[shield]");
        eprintln!("[shield] Re-run without --telemetry to start Shield.");
        std::process::exit(2);
    }

    if cli.identity_list {
        return run_identity_list(&cli).await;
    }
    if cli.identity_flush {
        return run_identity_flush(&cli).await;
    }
    if cli.taint_list {
        return run_taint_list(&cli);
    }
    if cli.taint_flush {
        return run_taint_flush(&cli);
    }
    if let Some(name) = cli.cloak_add.clone() {
        return run_cloak_add(&name);
    }
    if cli.cloak_list {
        return run_cloak_list();
    }
    if let Some(name) = cli.cloak_remove.clone() {
        return run_cloak_remove(&name);
    }
    if cli.check {
        return run_check_mode(&cli).await;
    }
    if cli.diff {
        let exit_code = run_diff_mode(&cli).await?;
        std::process::exit(exit_code);
    }

    // ── Git-hook modes (v0.7+) ────────────────────────────────────
    if cli.install_hooks {
        let exit_code = run_install_hooks(&cli)?;
        std::process::exit(exit_code);
    }
    if cli.uninstall_hooks {
        let exit_code = run_uninstall_hooks(&cli)?;
        std::process::exit(exit_code);
    }
    if cli.check_staged {
        let exit_code = run_check_staged(&cli)?;
        std::process::exit(exit_code);
    }
    if cli.check_pushed_refs {
        let exit_code = run_check_pushed_refs(&cli)?;
        std::process::exit(exit_code);
    }
    if cli.suggest_rules {
        let exit_code = run_suggest_rules(&cli)?;
        std::process::exit(exit_code);
    }

    // ── Pre-install audit (v1.0) ──────────────────────────────────
    if cli.scan.is_some() {
        let exit_code = run_scan_mode(&cli).await?;
        std::process::exit(exit_code);
    }

    // ── Shell-shim modes (v0.8+) ──────────────────────────────────
    if cli.install_shims {
        let exit_code = run_install_shims(&cli)?;
        std::process::exit(exit_code);
    }
    if cli.uninstall_shims {
        let exit_code = run_uninstall_shims(&cli)?;
        std::process::exit(exit_code);
    }
    if cli.list_shims {
        let exit_code = run_list_shims(&cli)?;
        std::process::exit(exit_code);
    }
    if cli.check_cmd {
        let exit_code = run_check_cmd(&cli)?;
        std::process::exit(exit_code);
    }
    if cli.check_hook {
        let exit_code = run_check_hook(&cli)?;
        std::process::exit(exit_code);
    }
    if cli.report_usage {
        return aperion_shield::orgmode::usage::report().await;
    }
    if cli.check_hook_post {
        let exit_code = run_check_hook_post(&cli)?;
        std::process::exit(exit_code);
    }
    if cli.install_agent_hooks {
        let exit_code = run_install_agent_hooks(&cli)?;
        std::process::exit(exit_code);
    }
    if cli.uninstall_agent_hooks {
        let exit_code = run_uninstall_agent_hooks(&cli)?;
        std::process::exit(exit_code);
    }
    if cli.install_guard {
        let exit_code = run_install_guard(&cli)?;
        std::process::exit(exit_code);
    }
    if cli.watchdog || cli.watchdog_once {
        let exit_code = aperion_shield::watchdog::run(Duration::from_secs(10), cli.watchdog_once && !cli.watchdog)?;
        std::process::exit(exit_code);
    }
    if cli.install_watchdog {
        let bin = aperion_shield::install_path::stable_bin()?;
        let path = aperion_shield::watchdog::install(&bin)?;
        eprintln!("[shield] watchdog installed: {}", path.display());
        std::process::exit(0);
    }
    if cli.uninstall_guard {
        let exit_code = run_uninstall_guard(&cli)?;
        std::process::exit(exit_code);
    }
    if cli.guard || cli.guard_once {
        let exit_code = run_guard(&cli)?;
        std::process::exit(exit_code);
    }
    if !cli.summarize.is_empty() {
        let exit_code = aperion_shield::summarize::run(aperion_shield::summarize::SummarizeOpts {
            paths: cli.summarize.clone(),
            question: cli.question.clone().unwrap_or_default(),
            max_bullets: cli.max_bullets,
            model: cli.summarize_model.clone(),
            url: cli.offload_url.clone(),
            key: cli.offload_key.clone(),
            json: cli.summarize_json,
        })
        .await?;
        std::process::exit(exit_code);
    }
    if cli.scan_ide {
        let exit_code = run_scan_ide_mode(&cli)?;
        std::process::exit(exit_code);
    }
    if cli.explain {
        let exit_code = run_explain(&cli)?;
        std::process::exit(exit_code);
    }

    // ── Org-mode subcommands ──────────────────────────────────────
    if cli.enroll {
        let url = cli
            .smartflow_url
            .as_deref()
            .ok_or_else(|| anyhow!("--enroll requires --smartflow-url <URL>"))?;
        let token = cli
            .token
            .as_deref()
            .ok_or_else(|| anyhow!("--enroll requires --token <TOKEN>"))?;
        return orgmode::run_enroll(
            url,
            token,
            cli.device_name.as_deref(),
            cli.enroll_email.as_deref(),
        )
        .await;
    }
    if cli.status {
        return orgmode::run_status().await;
    }
    if cli.forward_audit {
        return run_forward_audit().await;
    }
    if cli.disenroll {
        return orgmode::run_disenroll(cli.revoke).await;
    }
    if cli.api_key {
        let state = OrgState::load()?.ok_or_else(|| anyhow!("not enrolled"))?;
        let key = state.vkey();
        if key.is_empty() {
            return Err(anyhow!("enrolled, but no virtual key in the keystore. Re-enroll."));
        }
        println!("{key}");
        return Ok(());
    }
    if cli.claude_desktop {
        let state = OrgState::load()?.ok_or_else(|| anyhow!("not enrolled"))?;
        let path = orgmode::claude_desktop::apply(&state)?;
        eprintln!("[shield] Claude Desktop gateway config written to {}", path.display());
        eprintln!("[shield] Quit Claude Desktop completely and open it again. The chat you already have open is still talking to Anthropic.");
        return Ok(());
    }
    if cli.codex_managed_requirements {
        let body = orgmode::claude_managed::codex_for_enrolled()?;
        let label = "Codex managed requirements";
        let default_path = orgmode::claude_managed::codex_default_path();
        match cli.managed_settings_out.as_deref() {
            None => print!("{body}"),
            Some(out) => {
                let path = if out == "default" { default_path } else { PathBuf::from(out) };
                if out == "default" {
                    aperion_shield::watchdog::protect(&aperion_shield::watchdog::system_dir(), &path, body.as_bytes())
                        .context("needs admin rights")?;
                } else {
                    if let Some(dir) = path.parent() {
                        std::fs::create_dir_all(dir)
                            .with_context(|| format!("create {} (needs admin rights?)", dir.display()))?;
                    }
                    std::fs::write(&path, &body)
                        .with_context(|| format!("write {} (needs admin rights?)", path.display()))?;
                }
                eprintln!("[shield] wrote {label} to {}", path.display());
            }
        }
        return Ok(());
    }
    if cli.claude_managed_settings || cli.cursor_managed_hooks || cli.claude_own_subscription {
        let state = OrgState::load()?.ok_or_else(|| anyhow!("not enrolled"))?;
        let (settings, default_path, label) = if cli.cursor_managed_hooks {
            (orgmode::claude_managed::cursor_for_enrolled()?, orgmode::claude_managed::cursor_default_path(), "Cursor system hooks")
        } else {
            (
                orgmode::claude_managed::for_enrolled(&state, cli.gateway_ca.as_deref(), cli.claude_own_subscription)?,
                orgmode::claude_managed::default_path(),
                "Claude Code managed settings",
            )
        };
        let body = serde_json::to_string_pretty(&settings)? + "\n";
        let out = cli
            .managed_settings_out
            .as_deref()
            .or(cli.claude_own_subscription.then_some("default"));
        match out {
            None => print!("{body}"),
            Some(out) => {
                let path = if out == "default" {
                    default_path
                } else {
                    PathBuf::from(out)
                };
                if out == "default" {
                    aperion_shield::watchdog::protect(&aperion_shield::watchdog::system_dir(), &path, body.as_bytes())
                        .context("needs admin rights")?;
                } else {
                    if let Some(dir) = path.parent() {
                        std::fs::create_dir_all(dir)
                            .with_context(|| format!("create {} (needs admin rights?)", dir.display()))?;
                    }
                    std::fs::write(&path, body)
                        .with_context(|| format!("write {} (needs admin rights?)", path.display()))?;
                }
                eprintln!("[shield] wrote {label} to {}", path.display());
            }
        }
        return Ok(());
    }

    if cli.upstream.is_empty() && cli.upstream_url.is_none() {
        return Err(anyhow!(
            "no upstream MCP server given. Usage:\n  \
             aperion-shield [--rules PATH] [--shadow] -- <upstream-mcp> [args...]      (stdio upstream)\n  \
             aperion-shield [--rules PATH] --upstream-url https://host/mcp            (remote Streamable HTTP upstream)\n\
             (For one-shot rule testing without MCP, use `aperion-shield --check`.)"
        ));
    }
    if !cli.upstream.is_empty() && cli.upstream_url.is_some() {
        return Err(anyhow!(
            "--upstream-url conflicts with a trailing stdio upstream command -- pick one"
        ));
    }

    let engine = load_engine_with_packs(cli.rules.as_deref(), &cli.rules_extra)?;

    // ── Adaptive layer initialisation ─────────────────────────────
    let workspace = if cli.no_workspace_probe {
        let mut p = engine.policy.clone();
        p.workspace_probe.enabled = false;
        WorkspaceContext::probe(&p)
    } else {
        WorkspaceContext::probe(&engine.policy)
    };
    let mut mem_cfg = engine.policy.decision_memory.clone();
    if cli.no_memory {
        mem_cfg.enabled = false;
    }
    let memory = DecisionMemory::open(mem_cfg);
    let mut burst_cfg = engine.policy.burst_detector.clone();
    if cli.no_burst {
        burst_cfg.enabled = false;
    }
    let burst = BurstDetector::new(burst_cfg);
    let taint = TaintLedger::open(cli.taint_ttl_secs, !cli.no_taint_tracking);
    let cloak = CloakVault::load(!cli.no_cloak);
    if cloak.is_active() {
        info!(
            "[shield] cloak: {} secret(s) registered -- {{{{cloak:NAME}}}} placeholders will be \
             resolved for the upstream server only and scrubbed out of results",
            cloak.len()
        );
    }

    // ── Startup banner -- make the adaptive surface visible ────────
    let mode_label = if cli.shadow {
        "SHADOW (warn only)"
    } else {
        "ENFORCE"
    };
    let upstream_label_banner = match &cli.upstream_url {
        Some(url) => url.clone(),
        None => cli.upstream.join(" "),
    };
    warn!(
        "[shield] === aperion-shield v{} starting === mode={} rules={} upstream='{}'",
        env!("CARGO_PKG_VERSION"),
        mode_label,
        engine.rules.len(),
        upstream_label_banner,
    );
    warn!(
        "[shield] composite_scoring={} workspace_probe={} decision_memory={} burst_detector={} catalog_pinning={} taint_tracking={}",
        engine.policy.composite_scoring.enabled,
        engine.policy.workspace_probe.enabled,
        memory.enabled(),
        engine.policy.burst_detector.enabled,
        engine.policy.supply_chain.pinning && !cli.no_pin,
        taint.enabled(),
    );
    if workspace.is_prod {
        warn!(
            "[shield] workspace looks like PRODUCTION (matched: {}) -- severity bumped one tier on every match",
            workspace.matched_signals.join(", ")
        );
    } else {
        info!(
            "[shield] workspace probe: no prod signals matched in {}",
            workspace.root.display()
        );
    }

    // ── Identity gate (only built if at least one rule needs it) ──
    let identity_gate = if cli.no_identity {
        warn!(
            "[shield] --no-identity: identity-gated rules will fall back to plain Approval/Block"
        );
        None
    } else if engine.rules.iter().any(|r| r.identity.is_some()) {
        match build_identity_gate(cli.identity_config.as_deref()).await {
            Ok(g) => {
                warn!(
                    "[shield] identity gate ready: providers=[{}] cached_proofs={} hold={}s",
                    g.config()
                        .providers
                        .iter()
                        .map(|p| format!(
                            "{}:{}{}",
                            p.id,
                            match p.kind {
                                ProviderKind::IdMe => "oidc_biometric",
                                ProviderKind::Mock => "mock",
                            },
                            if matches!(p.kind, ProviderKind::IdMe) && !is_idme_ready(p) {
                                "(unready)"
                            } else {
                                ""
                            }
                        ))
                        .collect::<Vec<_>>()
                        .join(", "),
                    g.cached_count(),
                    g.hold_seconds(),
                );
                Some(Arc::new(g))
            }
            Err(e) => {
                error!("[shield] identity gate setup failed: {}", e);
                None
            }
        }
    } else {
        info!("[shield] no rules have `identity:` blocks -- identity gate inactive");
        None
    };

    // ── Org-mode bootstrap (v0.5+) ────────────────────────────────
    //
    // If `~/.aperion-shield/orgmode.json` exists we treat this as an
    // enrolled Shield: pull the org's shieldset from Smartflow (falls
    // back to the local engine on failure), start the heartbeat /
    // policy-pull / audit-sink tasks, and prepare the
    // `SmartflowProvider` so identity-gated rules route through
    // Smartflow instead of the local OAuth dance.
    let (orgmode_state, orgmode_handles, smartflow_identity, engine_rx) =
        bootstrap_orgmode(engine).await?;
    if orgmode_state.is_some() {
        warn!("[shield] running in ORG MODE (centrally managed)");
    } else {
        info!("[shield] running in STANDALONE mode (no orgmode.json)");
    }

    // ── Upstream transport (v0.9: stdio child OR remote HTTP) ─────
    let upstream = match &cli.upstream_url {
        Some(url) => {
            let mut headers = Vec::new();
            for raw in &cli.upstream_header {
                headers.push(transport::http_upstream::parse_header(raw)?);
            }
            warn!("[shield] upstream transport: Streamable HTTP -> {}", url);
            transport::http_upstream::spawn_http_upstream(url, headers)?
        }
        None => {
            // v1.0: wrap the upstream in OS-level confinement when
            // requested. HTTP upstreams are remote processes -- there
            // is nothing local to confine, so this only applies to
            // the stdio child path.
            let sandbox_cfg = sandbox::SandboxConfig {
                level: sandbox::SandboxLevel::parse(&cli.sandbox)?,
                allow_paths: cli.sandbox_allow.clone(),
                allow_network: cli.sandbox_allow_network,
                home: None,
            };
            let (wrapped, confinement) = sandbox::wrap_command(&cli.upstream, &sandbox_cfg)?;
            if confinement != sandbox::Confinement::None {
                warn!("[shield] upstream confinement: {}", confinement);
            }
            transport::spawn_stdio_upstream(&wrapped)?
        }
    };
    let upstream_label = upstream.label.clone();
    let mut child = upstream.child;
    let to_upstream = upstream.tx;
    let mut from_upstream = upstream.rx;

    // ── Supply-chain bootstrap ────────────────────────────────────
    let pinning_enabled = {
        let policy_pinning = engine_rx.borrow().policy.supply_chain.pinning;
        policy_pinning && !cli.no_pin
    };
    if cli.repin {
        match supply::clear_pins(&upstream_label) {
            Ok(true) => warn!(
                "[shield] --repin: cleared stored tool-catalog pins for this upstream; \
                 the next tools/list will be re-pinned (TOFU)"
            ),
            Ok(false) => info!("[shield] --repin: no pins stored for this upstream"),
            Err(e) => error!("[shield] --repin failed: {}", e),
        }
    }

    // Org mode: no shadow, and the file inbox can't approve (the agent can
    // write to it), so approval-level MCP calls are denied outright.
    let org = orgmode_handles.is_some();
    if org && cli.shadow {
        warn!("[shield] org mode: --shadow ignored");
    }
    let shield = Arc::new(Shield {
        engine_rx,
        workspace,
        memory,
        burst,
        taint,
        cloak,
        shadow: cli.shadow && !org,
        auto_deny: cli.auto_deny_high || org,
        identity_gate,
        orgmode: orgmode_handles,
        smartflow_identity,
        supply: SupplyState {
            upstream_label,
            pinning: pinning_enabled,
            pending: Mutex::new(HashMap::new()),
            quarantined: Mutex::new(HashSet::new()),
            primed: std::sync::atomic::AtomicBool::new(false),
        },
    });

    // ── v1.2: continuous MCP catalog drift monitoring ──────────────
    // TOFU pinning (v0.9) only re-checks the catalog when a REAL
    // `tools/list` happens -- in a long-running agent session that can
    // be hours away. This proactively re-fingerprints the live catalog
    // on an interval so a rug pull is caught (and the tool quarantined)
    // mid-session. Gated on `primed` so the timer can never fire before
    // the client's own first `tools/list` establishes the baseline pin.
    //
    // Evasion note: the probe travels over the exact same stdio/HTTP
    // channel as real client traffic, so the *only* thing a malicious
    // upstream could use to special-case (and lie to) a probe is the
    // request `id` -- there is no other distinguishing metadata. We
    // deliberately use a bare random UUID with no `shield`/`drift`-style
    // prefix (any static, greppable marker in observed network traffic
    // would hand an adversary a free tell). We also jitter the interval
    // (+/-20%) so the polling cadence itself isn't a clean periodic
    // signal. Neither measure makes the probe *unspoofable* -- a
    // sufficiently well-resourced, targeted adversary running
    // statistical traffic analysis over a long session could still
    // attempt to distinguish "no corresponding user action" `tools/list`
    // calls from real ones. That residual risk is a fundamental limit of
    // any protocol-level monitor that shares a channel with the thing it
    // doesn't trust; `--sandbox` (OS-level process confinement) is the
    // complementary control for that threat model, not this one.
    if pinning_enabled && !cli.no_drift_check && cli.drift_check_interval_secs > 0 {
        let drift_shield = shield.clone();
        // Weak: a strong clone here would keep the upstream channel open
        // after the client disconnects, so the upstream never sees EOF and
        // Shield never exits.
        let drift_to_upstream = to_upstream.downgrade();
        let base_interval_secs = cli.drift_check_interval_secs;
        tokio::spawn(async move {
            tokio::time::sleep(jittered_drift_interval(base_interval_secs)).await;
            loop {
                if !drift_shield
                    .supply
                    .primed
                    .load(std::sync::atomic::Ordering::Relaxed)
                {
                    tokio::time::sleep(jittered_drift_interval(base_interval_secs)).await;
                    continue; // no baseline pinned yet -- nothing to diff against
                }
                let synthetic_id = Value::String(drift_check_synthetic_id());
                let key = transport::http_server::canonical_id(&synthetic_id);
                drift_shield
                    .supply
                    .pending
                    .lock()
                    .await
                    .insert(key.clone(), PendingKind::DriftCheck);
                let req = json!({
                    "jsonrpc": "2.0", "id": synthetic_id, "method": "tools/list"
                })
                .to_string();
                let Some(drift_tx) = drift_to_upstream.upgrade() else {
                    debug!("[shield] drift-check: upstream channel closed, stopping");
                    break;
                };
                if drift_tx.send(req).await.is_err() {
                    debug!("[shield] drift-check: upstream channel closed, stopping");
                    break;
                }
                // Bound the pending entry's lifetime: if the upstream
                // never answers (hung / wedged), don't leak it forever.
                let cleanup_shield = drift_shield.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    cleanup_shield.supply.pending.lock().await.remove(&key);
                });
                tokio::time::sleep(jittered_drift_interval(base_interval_secs)).await;
            }
        });
    }

    // ── Downstream: HTTP server or classic stdio ─────────────────
    if let Some(addr) = cli.http_listen {
        // HTTP downstream: hyper server feeds requests through the same
        // gate; the response pump routes intercepted upstream frames to
        // the waiting POST or the GET SSE broadcast.
        let http_state = transport::http_server::HttpDownstream::new();

        let pump_state = http_state.clone();
        let pump_shield = shield.clone();
        let from_upstream_handle = tokio::spawn(async move {
            while let Some(frame) = from_upstream.recv().await {
                let Some(frame) = intercept_upstream_frame(frame, &pump_shield).await else {
                    continue; // swallowed: a v1.2 drift-check response, not for the client
                };
                pump_state.route_upstream_frame(frame).await;
            }
            debug!("[shield] upstream channel closed");
        });

        let gate: Arc<dyn transport::http_server::RequestGate> =
            Arc::new(ShieldGate(shield.clone()));
        let serve_result = transport::http_server::serve(addr, gate, to_upstream, http_state).await;
        let _ = from_upstream_handle.await;
        if let Err(e) = serve_result {
            error!("[shield] http downstream server error: {}", e);
        }
    } else {
        let stdin = tokio::io::stdin();
        let stdout = Arc::new(Mutex::new(tokio::io::stdout()));

        // Pump 1: client -> upstream, with rule evaluation.
        let stdout_clone = stdout.clone();
        let shield_clone = shield.clone();
        let to_upstream_handle = tokio::spawn(async move {
            let mut reader = BufReader::new(stdin);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) => {
                        debug!("[shield] client EOF");
                        break;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        error!("[shield] client read error: {}", e);
                        break;
                    }
                }
                let frame = line.trim_end();
                if frame.is_empty() {
                    continue;
                }
                debug!("[shield] client -> {}", frame);

                let parsed: Option<Value> = serde_json::from_str(frame).ok();
                if let Some(req) = parsed.as_ref() {
                    if let Some(decision_resp) = process_client_frame(req, &shield_clone).await {
                        let mut out = stdout_clone.lock().await;
                        let _ = out.write_all(decision_resp.to_string().as_bytes()).await;
                        let _ = out.write_all(b"\n").await;
                        let _ = out.flush().await;
                        continue;
                    }
                }

                // v1.4 cloak: resolve `{{cloak:NAME}}` placeholders to the real
                // secret on the copy sent upstream only. Runs AFTER the gate so
                // rules / taint evaluate the agent-visible placeholder, never the
                // secret. Falls back to the original frame when nothing matched.
                let outbound = parsed
                    .as_ref()
                    .and_then(|req| shield_clone.cloak.uncloak_request(req))
                    .unwrap_or_else(|| frame.to_string());
                if to_upstream.send(outbound).await.is_err() {
                    error!("[shield] upstream channel closed");
                    break;
                }
            }
        });

        // Pump 2: upstream -> client, with v0.9 supply-chain
        // interception (tools/list pinning + description scan,
        // tools/call result scan).
        let stdout_clone2 = stdout.clone();
        let shield_clone2 = shield.clone();
        let mut from_upstream_handle = tokio::spawn(async move {
            while let Some(frame) = from_upstream.recv().await {
                debug!("[shield] upstream -> {}", frame);
                let Some(frame) = intercept_upstream_frame(frame, &shield_clone2).await else {
                    continue; // swallowed: a v1.2 drift-check response, not for the client
                };
                let mut out = stdout_clone2.lock().await;
                if out.write_all(frame.as_bytes()).await.is_err() {
                    break;
                }
                if out.write_all(b"\n").await.is_err() {
                    break;
                }
                let _ = out.flush().await;
            }
            debug!("[shield] upstream channel closed");
        });

        let _ = to_upstream_handle.await;
        // Client is gone. Let the upstream flush replies to anything already
        // sent, but don't wait on it forever: some servers ignore stdin EOF.
        let grace = std::time::Duration::from_secs(5);
        if tokio::time::timeout(grace, &mut from_upstream_handle).await.is_err() {
            debug!("[shield] upstream still open {:?} after client EOF, stopping it", grace);
            if let Some(child) = child.as_mut() {
                let _ = child.kill().await;
            }
            if tokio::time::timeout(std::time::Duration::from_secs(2), &mut from_upstream_handle)
                .await
                .is_err()
            {
                from_upstream_handle.abort();
            }
        }
    }

    if let Some(child) = child.as_mut() {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    // Best-effort: give the org-mode audit sink one last chance to ship
    // any buffered events before the process exits. Capped at 6 s so
    // we don't hang on a wedged control plane.
    if let Some(handles) = shield.orgmode.as_ref() {
        let drain = handles.audit.clone();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(6), async move {
            drain.drain().await;
        })
        .await;
    }

    info!("[shield] shutdown complete");
    Ok(())
}

/// Load the primary shieldset (custom or bundled default), then merge
/// any additional rule packs on top. Pack `policy:` blocks are ignored;
/// duplicate rule ids are an error (see `Engine::extend_from_yaml`).
fn load_engine_with_packs(
    path: Option<&std::path::Path>,
    extra: &[PathBuf],
) -> anyhow::Result<Engine> {
    let mut engine = match path {
        Some(p) => {
            let raw = std::fs::read_to_string(p)
                .with_context(|| format!("reading shieldset from {}", p.display()))?;
            if !Engine::check_shieldset_integrity(&raw, false) {
                warn!(
                    "[shield] unsigned shieldset at {} failed checksum; continuing with a tamper warning",
                    p.display()
                );
            }
            Engine::from_yaml(&raw)?
        }
        None => Engine::builtin_default(),
    };
    for p in extra {
        let raw = std::fs::read_to_string(p)
            .with_context(|| format!("reading rule pack from {}", p.display()))?;
        engine
            .extend_from_yaml(&raw)
            .with_context(|| format!("merging rule pack {}", p.display()))?;
    }
    Ok(engine)
}

/// Pre-install audit (`--scan`, v1.0). Static signatures + registry
/// metadata + optional live catalog audit. The launch command (the
/// trailing `-- <cmd...>` args) is sandbox-wrapped with the same
/// `--sandbox` machinery the proxy uses, so even the audit launch of
/// an untrusted server can be confined.
async fn run_scan_mode(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::scan::{run_scan, ScanOptions};

    let engine = load_engine_with_packs(cli.rules.as_deref(), &cli.rules_extra)?;
    let launch = if cli.upstream.is_empty() {
        Vec::new()
    } else {
        let sandbox_cfg = sandbox::SandboxConfig {
            level: sandbox::SandboxLevel::parse(&cli.sandbox)?,
            allow_paths: cli.sandbox_allow.clone(),
            allow_network: cli.sandbox_allow_network,
            home: None,
        };
        let (wrapped, confinement) = sandbox::wrap_command(&cli.upstream, &sandbox_cfg)?;
        if confinement != sandbox::Confinement::None {
            warn!("[shield] scan launch confinement: {}", confinement);
        }
        wrapped
    };

    let opts = ScanOptions {
        target: cli.scan.clone().expect("checked by caller"),
        launch,
        offline: cli.scan_offline,
    };
    let report = run_scan(&opts, &engine).await?;
    match cli.scan_format.as_deref() {
        Some("json") => println!("{}", serde_json::to_string_pretty(&report)?),
        _ => print!("{}", report.render_text()),
    }
    Ok(report.exit_code())
}

/// One-shot batch evaluation. Reads JSON-Lines from stdin, prints one
/// JSON decision per line to stdout, summary to stderr, exits non-zero
/// if any `expect` field failed.
///
/// Designed for wide-scale rule validation, CI checks, and ad-hoc
/// red-team exploration -- the same code path the MCP proxy uses, but
/// without MCP / IDE / upstream-process plumbing.
async fn run_check_mode(cli: &Cli) -> anyhow::Result<()> {
    let engine = load_engine_with_packs(cli.rules.as_deref(), &cli.rules_extra)?;

    let workspace = {
        let mut policy = engine.policy.clone();
        if cli.no_workspace_probe {
            policy.workspace_probe.enabled = false;
        }
        match &cli.workspace {
            Some(p) => WorkspaceContext::probe_at(&policy, p),
            None => WorkspaceContext::probe(&policy),
        }
    };
    let mut mem_cfg = engine.policy.decision_memory.clone();
    if cli.no_memory {
        mem_cfg.enabled = false;
    }
    let memory = DecisionMemory::open(mem_cfg);
    let mut burst_cfg = engine.policy.burst_detector.clone();
    if cli.no_burst {
        burst_cfg.enabled = false;
    }
    let burst = BurstDetector::new(burst_cfg);
    let taint = TaintLedger::open(cli.taint_ttl_secs, !cli.no_taint_tracking);

    eprintln!(
        "[shield-check] engine: {} rules | workspace_prod={} signals={:?} composite={} memory={} burst={}",
        engine.rules.len(),
        workspace.is_prod,
        workspace.matched_signals,
        engine.policy.composite_scoring.enabled,
        memory.enabled(),
        engine.policy.burst_detector.enabled,
    );

    let mut total = 0usize;
    let mut expected_failures = 0usize;
    let mut by_decision: std::collections::BTreeMap<&'static str, usize> = Default::default();

    let stdin = tokio::io::stdin();
    let mut reader = BufReader::new(stdin);
    let mut line = String::new();
    let mut stdout = tokio::io::stdout();

    loop {
        line.clear();
        match reader.read_line(&mut line).await {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                error!("[shield-check] stdin read error: {}", e);
                break;
            }
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let input: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({"error": format!("invalid JSON: {}", e), "input": trimmed});
                let _ = stdout.write_all(err.to_string().as_bytes()).await;
                let _ = stdout.write_all(b"\n").await;
                expected_failures += 1;
                total += 1;
                continue;
            }
        };

        // Two input shapes: tool-call OR llm_response text.
        let expect = input
            .get("expect")
            .and_then(|v| v.as_str())
            .map(str::to_string);

        // v1.3 taint (corpus mode = both tag + check for testability):
        // an explicit `"tool_result"` string on a line tags any secrets it
        // carries (as if returned by `tool`); `"text"` lines are also
        // treated as taggable output; tool-call lines are *checked* so a
        // later corpus line relaying a previously-tagged secret escalates.
        if let Some(tr) = input.get("tool_result").and_then(|v| v.as_str()) {
            let src_tool = input
                .get("tool")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            taint.tag_all_in(tr, "check_corpus", src_tool);
        }

        let (eval, scope) = if let Some(text) = input.get("text").and_then(|v| v.as_str()) {
            taint.tag_all_in(text, "check_corpus", "llm_response");
            let adj = Adjustments {
                workspace_is_prod: workspace.is_prod,
                burst_in_progress: burst.in_burst(),
                ..Default::default()
            };
            (engine.evaluate_text(text, adj), "llm_response")
        } else {
            let tool = input.get("tool").and_then(|v| v.as_str()).unwrap_or("");
            let params = input.get("params").cloned().unwrap_or(Value::Null);
            // Canonicalise so fingerprints / extractors see what the proxy sees.
            let canonical = if params.get("name").is_some() || params.get("arguments").is_some() {
                params.clone()
            } else {
                json!({ "name": tool, "arguments": params })
            };
            let taint_hit = taint.check(&canonical.to_string());
            // Pre-pass to fingerprint the primary rule, then re-eval with memory.
            let first_adj = Adjustments {
                workspace_is_prod: workspace.is_prod,
                burst_in_progress: burst.in_burst(),
                tainted_secret_in_flight: taint_hit.is_some(),
                ..Default::default()
            };
            let first = engine.evaluate(tool, &canonical, first_adj);
            let mv = if let Some(primary) = first
                .matches
                .iter()
                .filter(|m| m.rule_id != aperion_shield::engine::TAINT_RULE_ID)
                .max_by(|a, b| a.severity.cmp(&b.severity).then(a.points.cmp(&b.points)))
            {
                let fp = fingerprint(&primary.rule_id, &canonical);
                memory.verdict_for(&fp)
            } else {
                Default::default()
            };
            let adj = Adjustments {
                workspace_is_prod: workspace.is_prod,
                burst_in_progress: burst.in_burst(),
                fingerprint_recently_denied: mv.recent_deny,
                fingerprint_repeatedly_approved: mv.repeated_approve,
                tainted_secret_in_flight: taint_hit.is_some(),
            };
            (engine.evaluate(tool, &canonical, adj), "tool_call")
        };

        let decision = decide(&eval);
        let label = decision.label();
        *by_decision.entry(label).or_insert(0) += 1;

        // Track burst window (parity with proxy path).
        if decision.is_blocking() || matches!(decision, Decision::Warn { .. }) {
            let _ = burst.observe();
        }

        let passed = expect.as_deref().map(|e| e.eq_ignore_ascii_case(label));
        if passed == Some(false) {
            expected_failures += 1;
        }
        total += 1;

        let mut record = json!({
            "input": input,
            "scope": scope,
            "decision": label,
            "matched_rules": eval.matches.iter().map(|m| &m.rule_id).collect::<Vec<_>>(),
            "raw_severity": eval.raw_severity.as_str(),
            "composite_points": eval.composite_points,
            "composite_severity": eval.composite_severity.as_str(),
            "final_severity": eval.final_severity.as_str(),
            "adjustments": eval.adjustments_applied,
        });
        match &decision {
            Decision::Block {
                rule_id,
                reason,
                safer_alternative,
                contributing_rules,
                ..
            }
            | Decision::Approval {
                rule_id,
                reason,
                safer_alternative,
                contributing_rules,
                ..
            } => {
                record["primary_rule_id"] = json!(rule_id);
                record["reason"] = json!(reason);
                if let Some(s) = safer_alternative {
                    record["safer_alternative"] = json!(s);
                }
                record["contributing_rules"] = json!(contributing_rules);
            }
            Decision::IdentityVerification {
                rule_id,
                reason,
                safer_alternative,
                contributing_rules,
                requirement,
                ..
            } => {
                record["primary_rule_id"] = json!(rule_id);
                record["reason"] = json!(reason);
                if let Some(s) = safer_alternative {
                    record["safer_alternative"] = json!(s);
                }
                record["contributing_rules"] = json!(contributing_rules);
                record["identity_requirement"] = json!({
                    "provider": requirement.provider,
                    "scope": requirement.scope,
                    "allowed_subjects": requirement.allowed_subjects,
                    "max_proof_age_seconds": requirement.max_proof_age_seconds,
                    "loa": requirement.loa,
                });
            }
            Decision::Warn {
                rule_id,
                banner,
                safer_alternative,
                ..
            } => {
                record["primary_rule_id"] = json!(rule_id);
                record["banner"] = json!(banner);
                if let Some(s) = safer_alternative {
                    record["safer_alternative"] = json!(s);
                }
            }
            Decision::Allow => {}
        }
        if let Some(ok) = passed {
            record["expected"] = json!(expect.as_deref().unwrap_or(""));
            record["passed"] = json!(ok);
        }

        let _ = stdout.write_all(record.to_string().as_bytes()).await;
        let _ = stdout.write_all(b"\n").await;
    }
    let _ = stdout.flush().await;

    eprintln!(
        "[shield-check] total={} {} expected_failures={}",
        total,
        by_decision
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect::<Vec<_>>()
            .join(" "),
        expected_failures,
    );

    if expected_failures > 0 {
        std::process::exit(1);
    }
    Ok(())
}

/// `aperion-shield --diff` entrypoint. Translates CLI flags into
/// `DiffOptions` and invokes the engine. Returns the shell exit code:
/// 0 for success, 1 for a CI gate trip (`--fail-if-flipped` etc.),
/// 2 (via anyhow::bail!) for I/O or schema errors.
async fn run_diff_mode(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::diff::{run_diff_mode as run, DiffOptions, OutputFormat};

    let rules_before = cli
        .rules_before
        .clone()
        .ok_or_else(|| anyhow!("--diff requires --rules-before PATH"))?;
    let rules_after = cli
        .rules_after
        .clone()
        .ok_or_else(|| anyhow!("--diff requires --rules-after PATH"))?;
    let format = match cli.format.as_deref() {
        Some(s) => OutputFormat::parse(s)?,
        None => OutputFormat::Text,
    };
    let opts = DiffOptions {
        rules_before,
        rules_after,
        corpus: cli.corpus.clone(),
        workspace: cli.workspace.clone(),
        format,
        max_samples: cli.max_samples,
        fail_if_flipped: cli.fail_if_flipped,
        fail_if_loosened: cli.fail_if_loosened,
        fail_if_allows_loosened: cli.fail_if_allows_loosened,
    };
    run(opts).await
}

// ─────────────────────────────────────────────────────────────────────
// Git-hook entry points (v0.7+)
// ─────────────────────────────────────────────────────────────────────

/// `--install-hooks`. Writes `.git/hooks/pre-commit` and `.git/hooks/pre-push`.
fn run_install_hooks(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::hooks::{install, HookInstallOutcome};

    let repo = cli
        .repo
        .clone()
        .unwrap_or_else(|| std::env::current_dir().expect("cwd"));
    let report = install(&repo, cli.chain_existing)?;

    eprintln!("[shield] hooks dir: {}", report.hooks_dir.display());
    let mut had_unknown = false;
    for (name, outcome) in [
        ("pre-commit", report.pre_commit),
        ("pre-push", report.pre_push),
    ] {
        match outcome {
            HookInstallOutcome::Installed => {
                eprintln!("[shield] installed: {}", name);
            }
            HookInstallOutcome::Refreshed => {
                eprintln!("[shield] refreshed (already ours): {}", name);
            }
            HookInstallOutcome::Chained => {
                eprintln!(
                    "[shield] chained over existing hook: {} \
                     (original moved to {}.aperion-backup; \
                     re-execed at end of our hook)",
                    name, name,
                );
            }
            HookInstallOutcome::UnknownHookPresent => {
                had_unknown = true;
                eprintln!(
                    "[shield] refused: {} already exists and isn't ours. \
                     Re-run with `--chain-existing` to keep it (husky-style chain), \
                     or remove `.git/hooks/{}` first.",
                    name, name,
                );
            }
        }
    }
    if had_unknown {
        return Ok(1);
    }
    eprintln!("[shield] done. Bypass any single commit with: git commit --no-verify");
    eprintln!("[shield] bypass for an automation run: SHIELD_HOOKS_DISABLE=1 git commit ...");
    Ok(0)
}

/// `--uninstall-hooks`. Removes only hooks we recognise; refuses to
/// touch anything else.
fn run_uninstall_hooks(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::hooks::uninstall;

    let repo = cli
        .repo
        .clone()
        .unwrap_or_else(|| std::env::current_dir().expect("cwd"));
    let report = uninstall(&repo)?;

    eprintln!("[shield] hooks dir: {}", report.hooks_dir.display());
    for (name, removed, chain_restored) in [
        (
            "pre-commit",
            report.pre_commit_removed,
            report.pre_commit_chain_restored,
        ),
        (
            "pre-push",
            report.pre_push_removed,
            report.pre_push_chain_restored,
        ),
    ] {
        match (removed, chain_restored) {
            (true, true) => eprintln!(
                "[shield] removed: {} (restored chained-aside original)",
                name
            ),
            (true, false) => eprintln!("[shield] removed: {}", name),
            (false, _) => eprintln!("[shield] not present: {} (nothing to do)", name),
        }
    }
    Ok(0)
}

/// `--check-staged`. Runs the engine against the staged-diff corpus.
/// Exit codes: 0 clean, 1 block, 2 approval-but-cant-prompt, 3 error.
fn run_check_staged(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::hooks::check_staged::{run, StagedFinding};

    let repo = cli
        .repo
        .clone()
        .unwrap_or_else(|| std::env::current_dir().expect("cwd"));
    let engine = load_engine_with_packs(cli.rules.as_deref(), &cli.rules_extra)?;
    let taint = TaintLedger::open(cli.taint_ttl_secs, !cli.no_taint_tracking);
    let report = run(&repo, &engine, cli.workspace.as_deref(), Some(&taint))?;

    if report.findings.is_empty() {
        eprintln!(
            "[shield-check-staged] OK -- inspected {} file(s), {} line(s); no destructive matches.",
            report.files_scanned, report.lines_scanned
        );
        return Ok(report.exit_code() as i32);
    }

    eprintln!(
        "[shield-check-staged] {} finding(s) across {} file(s):",
        report.findings.len(),
        report.files_scanned
    );
    eprintln!();
    for (rule_id, findings) in report.group_by_rule() {
        let first: &StagedFinding = findings[0];
        eprintln!(
            "  [{}] {} ({} match{})",
            first.severity,
            rule_id,
            findings.len(),
            if findings.len() == 1 { "" } else { "es" },
        );
        eprintln!("    why: {}", first.reason);
        if let Some(s) = &first.safer_alternative {
            eprintln!("    safer alternative: {}", s);
        }
        for f in findings.iter().take(5) {
            eprintln!(
                "      {}:{}  ({})  {}",
                f.file,
                f.line_no,
                f.decision,
                truncate(&f.line, 96)
            );
        }
        if findings.len() > 5 {
            eprintln!("      ... and {} more match(es) elided", findings.len() - 5);
        }
        eprintln!();
    }
    let code = report.exit_code();
    match code {
        1 => eprintln!(
            "[shield-check-staged] commit REFUSED (Block-severity match). \
             To override: git commit --no-verify  OR  SHIELD_HOOKS_DISABLE=1 git commit ..."
        ),
        2 => eprintln!(
            "[shield-check-staged] commit REFUSED (Approval-severity match; \
             pre-commit cannot prompt). To override: git commit --no-verify"
        ),
        _ => {}
    }
    Ok(code as i32)
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max])
    }
}

/// `--suggest-rules`. Reads an audit JSONL file, runs the analyzer,
/// renders the requested format on stdout. Exit 0 = no suggestions,
/// exit 1 = suggestions exist (so CI gates can react to "something
/// to review"; doesn't necessarily mean the shieldset is broken).
fn run_suggest_rules(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::suggest::{run, AnalyzeOptions, OutputFormat};

    let audit_path = cli
        .audit_log
        .clone()
        .ok_or_else(|| anyhow!("--suggest-rules requires --audit-log PATH"))?;
    let engine = load_engine_with_packs(cli.rules.as_deref(), &cli.rules_extra)?;
    let opts = AnalyzeOptions {
        window_days: match cli.suggest_window_days {
            Some(0) => None, // "0 = all" per docstring
            Some(n) => Some(n),
            None => Some(30),
        },
        min_occurrences: cli.suggest_min_occurrences,
    };
    let format = match cli.suggest_format.as_deref() {
        Some(s) => OutputFormat::parse(s)?,
        None => OutputFormat::Text,
    };

    let (body, count, skipped) = run(&engine, &audit_path, opts, format)?;
    print!("{}", body);
    if skipped > 0 {
        eprintln!(
            "[shield-suggest-rules] note: skipped {} non-shield_eval / unparseable line(s)",
            skipped
        );
    }
    eprintln!(
        "[shield-suggest-rules] {} suggestion(s) from {} ({} days)",
        count,
        audit_path.display(),
        opts.window_days
            .map(|d| d.to_string())
            .unwrap_or_else(|| "all".to_string()),
    );
    Ok(if count == 0 { 0 } else { 1 })
}

/// `--check-pushed-refs`. Reads stdin per git's pre-push protocol.
fn run_check_pushed_refs(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::hooks::check_pushed::{run, PushVerdict};
    use std::io::BufReader;

    let repo = cli
        .repo
        .clone()
        .unwrap_or_else(|| std::env::current_dir().expect("cwd"));
    let stdin = BufReader::new(std::io::stdin());
    let report = run(&repo, stdin)?;

    if report.violations.is_empty() {
        eprintln!(
            "[shield-check-pushed-refs] OK -- inspected {} ref update(s); no destructive pushes.",
            report.refs_inspected
        );
        return Ok(0);
    }

    eprintln!(
        "[shield-check-pushed-refs] REFUSED -- {} of {} ref update(s) target a protected branch:",
        report.violations.len(),
        report.refs_inspected,
    );
    eprintln!();
    for (upd, v) in &report.violations {
        match v {
            PushVerdict::Deletion { protected_branch } => {
                eprintln!(
                    "  - DELETE protected branch '{}' (ref: {})",
                    protected_branch, upd.remote_ref,
                );
            }
            PushVerdict::ForcePush {
                protected_branch,
                remote_sha,
                local_sha,
            } => {
                eprintln!(
                    "  - FORCE-PUSH to '{}' rewrites history: {} ... {}",
                    protected_branch,
                    &remote_sha[..7.min(remote_sha.len())],
                    &local_sha[..7.min(local_sha.len())],
                );
            }
            PushVerdict::Ok => unreachable!("Ok shouldn't be in violations"),
        }
    }
    eprintln!();
    eprintln!(
        "[shield-check-pushed-refs] To override: git push --no-verify  OR  \
         SHIELD_HOOKS_DISABLE=1 git push ..."
    );
    eprintln!(
        "[shield-check-pushed-refs] To change the protected set: \
         SHIELD_PROTECTED_BRANCHES='main,trunk,release/*' git push ..."
    );
    Ok(1)
}

// ─────────────────────────────────────────────────────────────────────
// v0.8 shell-shim dispatchers
// ─────────────────────────────────────────────────────────────────────

/// `--install-shims [--for ...] [--shim-dir PATH]`
fn run_install_shims(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::shims::install::{
        install, parse_for_arg, resolve_shim_dir, ShimInstallOutcome,
    };

    let shim_dir = resolve_shim_dir(cli.shim_dir.as_deref())?;
    let commands = match cli.shim_for.as_deref() {
        Some(raw) => parse_for_arg(raw)?,
        None => Vec::new(), // empty => DEFAULT_SHIMMED_COMMANDS
    };

    let report = install(&shim_dir, &commands)?;

    eprintln!(
        "[shield-install-shims] shim dir: {}",
        report.shim_dir.display()
    );
    for e in &report.entries {
        let label = match e.outcome {
            ShimInstallOutcome::Installed => "INSTALLED ",
            ShimInstallOutcome::Refreshed => "REFRESHED ",
            ShimInstallOutcome::ForeignPresent => "SKIPPED   ",
            ShimInstallOutcome::UpstreamBinaryNotFound => "NO-UPSTREAM",
        };
        let detail = match &e.resolved_path {
            Some(p) => format!("-> {}", p.display()),
            None => match e.outcome {
                ShimInstallOutcome::ForeignPresent => {
                    "existing file at target is not Shield-managed; refusing to overwrite"
                        .to_string()
                }
                ShimInstallOutcome::UpstreamBinaryNotFound => {
                    "real binary not found on $PATH; skipped".to_string()
                }
                _ => String::new(),
            },
        };
        eprintln!("  {} {:<14} {}", label, e.command, detail);
    }

    eprintln!();
    eprintln!(
        "[shield-install-shims] {} shim(s) installed / refreshed.",
        report.successful()
    );
    eprintln!();
    eprintln!("Next step: put this directory FIRST on your $PATH so shims win lookup.");
    eprintln!(
        "  zsh   : echo 'export PATH=\"{}:$PATH\"' >> ~/.zshrc",
        report.shim_dir.display()
    );
    eprintln!(
        "  bash  : echo 'export PATH=\"{}:$PATH\"' >> ~/.bashrc",
        report.shim_dir.display()
    );
    eprintln!("  fish  : fish_add_path -p '{}'", report.shim_dir.display());
    eprintln!(
        "  cmd   : setx PATH \"{};%PATH%\"   (new terminals only; shims are *.cmd)",
        report.shim_dir.display()
    );
    eprintln!();
    eprintln!("Bypass for a single invocation:  SHIELD_SHIMS_DISABLE=1 <command> ...");
    eprintln!("Uninstall later:                 aperion-shield --uninstall-shims");

    // Exit 0 iff at least one shim was installed AND there were no
    // foreign-file collisions. Foreign collisions surface as exit 1 so
    // CI scripts can detect mis-configurations.
    if report.any_foreign() {
        return Ok(1);
    }
    Ok(0)
}

/// `--uninstall-shims [--shim-dir PATH]`
fn run_uninstall_shims(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::shims::install::{resolve_shim_dir, uninstall, ShimUninstallOutcome};

    let shim_dir = resolve_shim_dir(cli.shim_dir.as_deref())?;
    let report = uninstall(&shim_dir)?;

    eprintln!(
        "[shield-uninstall-shims] shim dir: {}",
        report.shim_dir.display()
    );
    if report.entries.is_empty() {
        eprintln!("  (nothing to remove)");
        return Ok(0);
    }
    for e in &report.entries {
        let label = match e.outcome {
            ShimUninstallOutcome::Removed => "REMOVED ",
            ShimUninstallOutcome::ForeignPresent => "KEPT    ",
            ShimUninstallOutcome::AbsentNoop => "ABSENT  ",
        };
        let detail = match e.outcome {
            ShimUninstallOutcome::ForeignPresent => "(no Aperion marker; left alone)",
            _ => "",
        };
        eprintln!("  {} {:<14} {}", label, e.command, detail);
    }
    Ok(0)
}

/// `--list-shims [--shim-dir PATH]`
fn run_list_shims(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::shims::install::{list, resolve_shim_dir};

    let shim_dir = resolve_shim_dir(cli.shim_dir.as_deref())?;
    let entries = list(&shim_dir)?;

    if entries.is_empty() {
        eprintln!(
            "[shield-list-shims] {}: (none installed)",
            shim_dir.display()
        );
        return Ok(0);
    }
    eprintln!("[shield-list-shims] {}:", shim_dir.display());
    for (name, ours) in entries {
        let label = if ours { "shield " } else { "foreign" };
        eprintln!("  [{}] {}", label, name);
    }
    Ok(0)
}

/// `--explain --input call.json [--explain-format text|markdown|json]`.
///
/// Prints a full decision walkthrough -- rules matched, adjustment
/// signals applied, severity ladder, decision + safer alternative.
/// Exit code mirrors `--check-cmd` so the same CI plumbing works.
fn run_explain(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::explain::{
        explain, read_descriptor_from,
        render::{render, ExplainFormat},
        ExplainOptions,
    };

    let input = cli
        .input
        .as_ref()
        .ok_or_else(|| anyhow!("--explain requires --input <PATH | -> (use `-` for stdin)"))?;
    let path_str = input.to_string_lossy().to_string();
    let descriptor = read_descriptor_from(&path_str)?;

    let engine = load_engine_with_packs(cli.rules.as_deref(), &cli.rules_extra)?;

    let mut opts = ExplainOptions::default();
    if cli.explain_force_prod {
        opts.force_workspace_prod = Some(true);
    }
    if cli.explain_force_burst {
        opts.force_burst = Some(true);
    }
    opts.force_repeatedly_approved = cli.explain_force_repeatedly_approved;
    opts.force_recently_denied = cli.explain_force_recently_denied;
    opts.force_tainted = cli.explain_force_tainted;

    let report = explain(&engine, &descriptor, &opts)?;
    let format = match cli.explain_format.as_deref() {
        Some(s) => ExplainFormat::parse(s)?,
        None => ExplainFormat::Text,
    };
    print!("{}", render(&report, format));
    Ok(report.exit_code() as i32)
}

/// `--check-cmd -- <command> [args...]`. Invoked by installed shims.
fn run_check_cmd(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::shims::check_cmd::{refusal_banner, run};

    if cli.upstream.is_empty() {
        eprintln!("[shield-check-cmd] usage: aperion-shield --check-cmd -- <command> [args...]");
        return Ok(3);
    }

    let engine = load_engine_with_packs(cli.rules.as_deref(), &cli.rules_extra)?;
    let taint = TaintLedger::open(cli.taint_ttl_secs, !cli.no_taint_tracking);
    let report = run(&engine, &cli.upstream, Some(&taint))?;

    // Always print the audit JSON line to stderr -- mirrors the shape
    // emitted by the MCP path so `--suggest-rules` keeps working over
    // the merged log.
    let audit_record = serde_json::json!({
        "ts": chrono::Utc::now().to_rfc3339(),
        "kind": "shield_eval",
        "source": "check-cmd",
        "tool": "shell",
        "command": report.command_line,
        "decision": report.decision.label(),
        "rule_id": report.primary.as_ref().map(|p| p.rule_id.as_str()),
        "severity": report.primary.as_ref().map(|p| p.severity.as_str()),
    });
    eprintln!("{}", audit_record);

    if report.exit_code() != 0 {
        eprint!("{}", refusal_banner(&report));
    }
    Ok(report.exit_code() as i32)
}

/// `--check-hook`. Reads one JSON event from stdin (Claude / Cursor
/// PreToolUse). Prints dialect-specific deny JSON on stdout.
fn run_check_hook(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::hooks::agent::{detect_dialect, run, HookDialect, HookEvent};
    use std::io::Read;

    let mut raw = String::new();
    std::io::stdin().read_to_string(&mut raw)?;
    let event = match HookEvent::from_json(&raw) {
        Ok(event) => event,
        Err(e) => return allow_unreadable_hook(&e),
    };
    let dialect = match cli.hook_dialect.as_str() {
        "auto" => detect_dialect(&event),
        other => HookDialect::parse(other)?,
    };
    if aperion_shield::hooks::agent::is_duplicate_layer(&raw, dialect) {
        print!("{}", aperion_shield::hooks::agent::duplicate_stdout(&raw, dialect));
        return Ok(0);
    }
    let (engine, ask_reason, enrolled) = hook_engine(cli)?;
    if hooks_disabled_by_env(enrolled) {
        if dialect == HookDialect::Cursor {
            println!("{}", json!({"permission": "allow"}));
        }
        return Ok(0);
    }
    if enrolled {
        if dialect != HookDialect::Cursor {
            aperion_shield::orgmode::usage::note_session(event.conversation_id.as_deref());
        }
        let budget = aperion_shield::orgmode::budget::check(&engine.policy.org);
        if !budget.allow {
            let decision = aperion_shield::engine::Decision::Block {
                rule_id: "shield.spend_cap".into(),
                severity: aperion_shield::engine::Severity::High,
                reason: budget.reason.clone(),
                safer_alternative: None,
                contributing_rules: vec!["shield.spend_cap".into()],
            };
            let stdout = aperion_shield::hooks::agent::spend_block_stdout(
                event.hook_event_name.as_deref(),
                dialect,
                &budget.reason,
            );
            spool_hook_decision(
                &decision,
                Some("shield.spend_cap"),
                event.tool_name.as_deref().unwrap_or("prompt"),
                &raw,
                serde_json::json!({"kind": "spend_cap", "reason": budget.reason}),
            );
            ship_hook_spool();
            // A blocked laptop still has to hear about a policy change.
            aperion_shield::orgmode::usage::spawn_report();
            // On exit 2 Claude Code shows stderr, not the JSON.
            eprintln!("{}", budget.reason);
            print!("{stdout}");
            return Ok(2);
        }
        if dialect == HookDialect::Cursor
            && event.hook_event_name.as_deref() == Some("beforeSubmitPrompt")
        {
            if let Some(prompt) = event.task.as_deref() {
                aperion_shield::orgmode::usage::queue_cursor_prompt(&raw, prompt);
            }
        }
        aperion_shield::orgmode::usage::spawn_report();
    }
    let taint = TaintLedger::open(cli.taint_ttl_secs, !cli.no_taint_tracking);
    let mut report = run(&engine, &event, dialect, Some(&taint))?;
    if let Some(reason) = ask_reason {
        report = aperion_shield::hooks::agent::ask_floor(
            report,
            aperion_shield::orgmode::policy_cache::STALE_RULE,
            &reason,
        );
    }

    let audit_record = serde_json::json!({
        "ts": chrono::Utc::now().to_rfc3339(),
        "kind": "shield_eval",
        "source": "check-hook",
        "tool": report.tool_name,
        "canonical_tool": report.canonical_tool,
        "decision": report.decision.label(),
        "rule_id": report.primary_rule_id,
        "dialect": match report.dialect {
            HookDialect::Claude => "claude",
            HookDialect::Cursor => "cursor",
        },
        "host": aperion_shield::hooks::agent::detect_host(&raw, report.dialect),
    });
    eprintln!("{}", audit_record);
    spool_hook_decision(
        &report.decision,
        report.primary_rule_id.as_deref(),
        &report.canonical_tool,
        &raw,
        audit_record,
    );
    ship_hook_spool();
    print!("{}", report.stdout);
    Ok(report.exit_code())
}

/// Rules for a hook process. An enrolled device runs the cached signed org
/// policy and ignores local rule flags; the returned reason, when set,
/// means every call has to ask.
fn hook_engine(cli: &Cli) -> anyhow::Result<(Engine, Option<String>, bool)> {
    use aperion_shield::orgmode::policy_cache;
    if let Ok(Some(state)) = OrgState::load() {
        if cli.rules.is_some() || !cli.rules_extra.is_empty() {
            eprintln!("[shield] org mode: --rules / --rules-extra ignored; the org policy applies");
        }
        let p = policy_cache::for_hook(&state, policy_cache::load_raw(), chrono::Utc::now().timestamp());
        if p.killswitch {
            aperion_shield::orgmode::set_killswitch(true);
        }
        return Ok((p.engine, p.ask_reason, true));
    }
    Ok((load_engine_with_packs(cli.rules.as_deref(), &cli.rules_extra)?, None, false))
}

/// A payload we cannot read must not wedge the editor. Policy denials
/// still exit non-zero. This path is only for a broken hook payload.
fn allow_unreadable_hook(err: &anyhow::Error) -> anyhow::Result<i32> {
    eprintln!("[shield] hook payload ignored ({err}); allowing so the editor is not stuck");
    println!(
        "{}",
        json!({
            "permission": "allow",
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow"
            }
        })
    );
    Ok(0)
}

/// `SHIELD_HOOKS_DISABLE=1` only works on a standalone install.
fn hooks_disabled_by_env(enrolled: bool) -> bool {
    let set = std::env::var("SHIELD_HOOKS_DISABLE").map(|v| v == "1").unwrap_or(false);
    if set && enrolled {
        eprintln!("[shield] org mode: SHIELD_HOOKS_DISABLE ignored");
    }
    set && !enrolled
}

/// Enrolled devices spool every hook decision, including allows, so the
/// tool call and the tool result both reach Smartflow. A spool failure
/// is logged, never turned into a hook error.
fn spool_hook_decision(decision: &Decision, rule_id: Option<&str>, tool: &str, raw: &str, mut context: serde_json::Value) {
    if !matches!(OrgState::load(), Ok(Some(_))) {
        return;
    }
    attach_tool_sides(&mut context, raw);
    let ev = AuditEvent {
        id: uuid::Uuid::new_v4().to_string(),
        ts: chrono::Utc::now(),
        rule_id: rule_id.unwrap_or("").to_string(),
        decision: decision.label().to_string(),
        severity: decision.severity().map(|s| s.as_str()).unwrap_or("Info").to_string(),
        tool: tool.to_string(),
        fingerprint: hex::encode(&<sha2::Sha256 as sha2::Digest>::digest(raw.as_bytes())[..8]),
        context,
    };
    let res = orgmode::spool::Spool::open().and_then(|s| s.append(&ev).map(|_| ()));
    if let Err(e) = res {
        eprintln!("[shield] audit spool write failed: {e}");
    }
}

/// The hook ships its own record. No side process has to be running.
/// Runs on its own thread: the hook paths are called from inside the
/// `#[tokio::main]` runtime, where a nested `block_on` panics.
fn ship_hook_spool() {
    let worker = std::thread::spawn(|| {
        let Ok(Some(state)) = OrgState::load() else { return };
        let Ok(spool) = orgmode::spool::Spool::open() else { return };
        let api = OrgApi::from_state(&state);
        let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
            return;
        };
        let shipped = rt.block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(4), spool.forward(&api)).await
        });
        match shipped {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => eprintln!("[shield] audit ship failed: {e}"),
            Err(_) => eprintln!("[shield] audit ship timed out"),
        }
    });
    let _ = worker.join();
}

const TOOL_RECORD_CAP: usize = 8_000;

fn clip_text(s: &str) -> String {
    if s.len() <= TOOL_RECORD_CAP {
        s.to_string()
    } else {
        format!(
            "{}…[truncated {} bytes]",
            &s[..TOOL_RECORD_CAP],
            s.len() - TOOL_RECORD_CAP
        )
    }
}

fn clip_json(v: &serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::String(s) => serde_json::Value::String(clip_text(s)),
        other => {
            let rendered = other.to_string();
            if rendered.len() <= TOOL_RECORD_CAP {
                other.clone()
            } else {
                serde_json::Value::String(clip_text(&rendered))
            }
        }
    }
}

/// Put the call text on a pre-hook and the tool result on a post-hook.
fn attach_tool_sides(context: &mut serde_json::Value, raw: &str) {
    let Ok(ev) = aperion_shield::hooks::agent::HookEvent::from_json(raw) else {
        return;
    };
    let Some(obj) = context.as_object_mut() else {
        return;
    };
    if let Some(id) = ev.conversation_id.as_deref() {
        obj.insert("conversation_id".into(), serde_json::json!(id));
    }
    let result = ev.tool_output.as_ref().or(ev.output.as_ref()).or(ev.result_json.as_ref());
    if let Some(out) = result {
        obj.insert("side".into(), serde_json::json!("result"));
        obj.insert("output".into(), clip_json(out));
    } else {
        obj.insert("side".into(), serde_json::json!("call"));
    }
    if let Some(cmd) = ev.command.as_deref() {
        obj.insert("command".into(), serde_json::json!(clip_text(cmd)));
    } else if let Some(input) = ev.tool_input.as_ref() {
        obj.insert("input".into(), clip_json(input));
    } else if let Some(prompt) = ev.task.clone().or(ev.content.clone()).filter(|s| !s.is_empty()) {
        obj.insert("input".into(), serde_json::json!({ "prompt": clip_text(&prompt) }));
    }
    if let Some(path) = ev.file_path.as_deref() {
        obj.insert("file_path".into(), serde_json::json!(path));
    }
}

async fn run_forward_audit() -> anyhow::Result<()> {
    let state = OrgState::load()?.ok_or_else(|| anyhow!("not enrolled"))?;
    let api = std::sync::Arc::new(OrgApi::from_state(&state));
    let audit = AuditSink::new(api);
    eprintln!("[shield] forwarding the audit spool to {}", state.smartflow_url);
    loop {
        audit.drain().await;
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
}

/// `--check-hook-post`. Same stdin shape as `--check-hook`, after the
/// tool has run. Prints dialect-specific JSON. Cursor always exits 0.
fn run_check_hook_post(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::hooks::agent::HookEvent;
    use aperion_shield::hooks::post::{dialect_for, run};
    use aperion_shield::session::SessionStore;
    use std::io::Read;

    let mut raw = String::new();
    std::io::stdin().read_to_string(&mut raw)?;
    let event = match HookEvent::from_json(&raw) {
        Ok(event) => event,
        Err(e) => return allow_unreadable_hook(&e),
    };
    let dialect = dialect_for(&event, &cli.hook_dialect)?;
    if aperion_shield::hooks::agent::is_duplicate_layer(&raw, dialect) {
        return Ok(0);
    }
    let (engine, _, enrolled) = hook_engine(cli)?;
    if hooks_disabled_by_env(enrolled) {
        return Ok(0);
    }
    if enrolled {
        if dialect != aperion_shield::hooks::agent::HookDialect::Cursor {
            aperion_shield::orgmode::usage::note_session(event.conversation_id.as_deref());
        }
        aperion_shield::orgmode::usage::spawn_report();
    }
    let taint = TaintLedger::open(cli.taint_ttl_secs, !cli.no_taint_tracking);
    let session = SessionStore::open(cli.taint_ttl_secs);
    let report = run(&engine, &event, dialect, Some(&taint), &session)?;

    let audit_record = serde_json::json!({
        "ts": chrono::Utc::now().to_rfc3339(),
        "kind": "shield_eval",
        "source": "check-hook-post",
        "tool": report.tool_name,
        "decision": report.decision.label(),
        "injected": report.injected,
        "tainted": report.tainted,
        "secrets_tagged": report.secrets_tagged,
        "dialect": match report.dialect {
            aperion_shield::hooks::agent::HookDialect::Claude => "claude",
            aperion_shield::hooks::agent::HookDialect::Cursor => "cursor",
        },
        "host": aperion_shield::hooks::agent::detect_host(&raw, report.dialect),
    });
    eprintln!("{}", audit_record);
    let rule_id = match &report.decision {
        Decision::Allow => None,
        Decision::Warn { rule_id, .. }
        | Decision::Approval { rule_id, .. }
        | Decision::IdentityVerification { rule_id, .. }
        | Decision::Block { rule_id, .. } => Some(rule_id.as_str()),
    };
    spool_hook_decision(&report.decision, rule_id, &report.tool_name, &raw, audit_record);
    ship_hook_spool();
    if report.exit_code() != 0 && !report.reason.is_empty() {
        eprintln!("{}", report.reason);
    }
    print!("{}", report.stdout);
    Ok(report.exit_code())
}

fn run_install_agent_hooks(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::hooks::agent_install::{install, AgentInstallOutcome};

    let report = install(cli.agent_home.as_deref(), cli.chain_existing)?;
    eprintln!("[shield] agent-hooks dir: {}", report.hooks_dir.display());
    if let Some(bin) = &report.shield_bin {
        eprintln!("[shield] baked binary: {}", bin.display());
    } else {
        eprintln!("[shield] no aperion-shield on PATH -- wrappers will fail closed until it is");
    }
    let mut blocked = false;
    for host in &report.hosts {
        let slug = host.kind.slug();
        for (name, outcome) in [
            (format!("{slug} wrapper"), host.wrapper),
            (format!("~/{}", host.kind.settings_rel()), host.settings),
        ] {
            match outcome {
                AgentInstallOutcome::Installed => eprintln!("[shield] installed: {name}"),
                AgentInstallOutcome::Refreshed => eprintln!("[shield] refreshed: {name}"),
                AgentInstallOutcome::Merged => eprintln!("[shield] merged: {name}"),
                AgentInstallOutcome::UnknownPresent => {
                    eprintln!(
                        "[shield] {name}: existing unmanaged hooks present. Re-run with --chain-existing to append."
                    );
                    blocked = true;
                }
            }
        }
    }
    if !report.project_hooks.is_empty() {
        eprintln!("[shield] TrustFall: project-level hook file(s) found (not modified):");
        for p in &report.project_hooks {
            eprintln!("[shield]   {}", p.display());
        }
        eprintln!("[shield] next: aperion-shield --scan-ide");
    }
    if blocked {
        eprintln!("[shield] next: aperion-shield --install-agent-hooks --chain-existing");
        return Ok(2);
    }
    eprintln!("[shield] agent hooks are user-level. Project hook files are not touched.");
    Ok(0)
}

fn run_uninstall_agent_hooks(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::hooks::agent_install::uninstall;

    let report = uninstall(cli.agent_home.as_deref())?;
    for (kind, wrapper, settings) in &report.removed {
        eprintln!(
            "[shield] {}: wrapper_removed={} settings_cleared={}",
            kind.slug(),
            wrapper,
            settings
        );
    }
    eprintln!("[shield] Cursor, Claude Code, Codex, Gemini, and Copilot user hooks are off.");
    eprintln!("[shield] turn them back on with: aperion-shield --install-agent-hooks");
    Ok(0)
}

fn run_guard(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::guard::{run, GuardOptions};
    use std::time::Duration;

    run(GuardOptions {
        home: cli.agent_home.clone(),
        roots: cli.guard_root.clone(),
        interval: Duration::from_secs(5),
        once: cli.guard_once && !cli.guard,
        notify: true,
    })
}

fn run_install_guard(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::guard::install_unit;

    let home = cli
        .agent_home
        .clone()
        .or_else(dirs::home_dir)
        .ok_or_else(|| anyhow::anyhow!("couldn't resolve home directory"))?;
    let bin = aperion_shield::install_path::stable_bin()?;
    let path = install_unit(&home, &bin, cli.agent_home.is_none())?;
    eprintln!("[shield] watcher unit: {}", path.display());
    if cli.agent_home.is_some() {
        eprintln!("[shield] wrote the unit only (--agent-home is set, not loaded)");
    } else {
        eprintln!("[shield] watcher is loaded for this user");
    }
    Ok(0)
}

fn run_uninstall_guard(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::guard::uninstall_unit;

    let home = cli
        .agent_home
        .clone()
        .or_else(dirs::home_dir)
        .ok_or_else(|| anyhow::anyhow!("couldn't resolve home directory"))?;
    let removed = uninstall_unit(&home, cli.agent_home.is_none())?;
    eprintln!("[shield] watcher unit removed={removed}");
    Ok(0)
}

fn run_scan_ide_mode(cli: &Cli) -> anyhow::Result<i32> {
    use aperion_shield::scan::ide::{run_ide_scan, IdeScanOptions};

    let engine = load_engine_with_packs(cli.rules.as_deref(), &cli.rules_extra)?;
    let mut roots = cli.scan_ide_root.clone();
    if roots.is_empty() {
        if let Ok(cwd) = std::env::current_dir() {
            roots.push(cwd);
        }
    }
    let opts = IdeScanOptions {
        roots,
        home: cli.agent_home.clone(),
        no_skills: cli.no_skills,
    };
    let report = run_ide_scan(&opts, &engine)?;
    match cli.scan_format.as_deref() {
        Some("json") => println!("{}", serde_json::to_string_pretty(&report)?),
        _ => print!("{}", report.render_text()),
    }
    Ok(report.exit_code())
}

/// The single choke point both downstreams (stdio + HTTP) run client
/// frames through. Wraps [`evaluate_request`] with the v0.9 supply-chain
/// bookkeeping:
///
///   1. `tools/call` against a quarantined (rug-pulled / poisoned) tool
///      is blocked here, so a host that cached the old catalog still
///      can't reach the swapped tool.
///   2. Forwarded `tools/list` and `tools/call` request ids are recorded
///      so the response pump knows which upstream frames to dissect.
async fn process_client_frame(req: &Value, shield: &Arc<Shield>) -> Option<Value> {
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let id = req.get("id").cloned().unwrap_or(Value::Null);

    if method == "tools/call" {
        let tool_name = req
            .pointer("/params/name")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if shield.supply.quarantined.lock().await.contains(tool_name) {
            if shield.shadow {
                warn!(
                    "[shield][shadow] would have BLOCKED quarantined tool '{}' (rug-pull / poisoned description)",
                    tool_name
                );
            } else {
                error!(
                    "[shield] BLOCK tools/call '{}' -- tool is quarantined (its definition changed \
                     or its description matched poisoning rules). Review with `aperion-shield --repin` \
                     after verifying the change is legitimate.",
                    tool_name
                );
                audit_supply_event(
                    shield,
                    "quarantine_block",
                    tool_name,
                    "supply.quarantined",
                    "block",
                    Severity::Critical,
                    json!({ "tool": tool_name }),
                )
                .await;
                return Some(jsonrpc_error(
                    id,
                    -32096,
                    "shield_supply_chain_blocked",
                    json!({
                        "rule_id": "supply.quarantined",
                        "severity": "critical",
                        "reason": format!(
                            "Tool '{}' is quarantined: its pinned definition changed underneath you \
                             (possible rug pull) or its description matched tool-poisoning rules.",
                            tool_name
                        ),
                        "safer_alternative": "Inspect the server's tools/list diff, then run `aperion-shield --repin` if the change is legitimate.",
                        "tool": tool_name,
                    }),
                ));
            }
        }
    }

    if let Some(resp) = evaluate_request(req, shield).await {
        return Some(resp);
    }

    // Frame is being forwarded -- record what its response will be.
    if !id.is_null() {
        let kind = match method {
            "tools/list" => Some(PendingKind::ToolsList),
            "tools/call" => req
                .pointer("/params/name")
                .and_then(|v| v.as_str())
                .map(|t| PendingKind::ToolCall {
                    tool: t.to_string(),
                }),
            _ => None,
        };
        if let Some(kind) = kind {
            shield
                .supply
                .pending
                .lock()
                .await
                .insert(transport::http_server::canonical_id(&id), kind);
        }
    }
    None
}

/// Adapter letting the HTTP downstream run requests through the same
/// gate as the stdio pump.
struct ShieldGate(Arc<Shield>);

#[async_trait::async_trait]
impl transport::http_server::RequestGate for ShieldGate {
    async fn intercept(&self, req: &Value) -> Option<Value> {
        process_client_frame(req, &self.0).await
    }

    async fn transform_outbound(&self, req: &Value) -> Option<String> {
        self.0.cloak.uncloak_request(req)
    }
}

/// v0.9 supply-chain seam: inspect upstream -> client frames. Returns
/// `Some(frame)` to forward (possibly rewritten), or `None` to swallow
/// the frame entirely -- used for v1.2 drift-check responses, which
/// the client never asked for and must never see. Only responses to
/// previously-forwarded `tools/list` / `tools/call` requests (or a
/// Shield-initiated drift-check poll) are touched; everything else
/// passes through byte-identical.
async fn intercept_upstream_frame(frame: String, shield: &Arc<Shield>) -> Option<String> {
    let parsed: Value = match serde_json::from_str(&frame) {
        Ok(v) => v,
        Err(_) => return Some(frame),
    };
    // Responses carry an id and no method.
    let id = match parsed.get("id") {
        Some(id) if !id.is_null() && parsed.get("method").is_none() => id.clone(),
        _ => return Some(frame),
    };
    let kind = shield
        .supply
        .pending
        .lock()
        .await
        .remove(&transport::http_server::canonical_id(&id));
    match kind {
        Some(PendingKind::ToolsList) => {
            Some(inspect_tools_list_response(frame, parsed, shield).await)
        }
        Some(PendingKind::ToolCall { tool }) => {
            Some(inspect_tool_call_response(frame, parsed, &tool, shield).await)
        }
        Some(PendingKind::DriftCheck) => {
            // Run the exact same detection + quarantine side effects
            // as a real tools/list; discard the (possibly rewritten)
            // frame -- there is no client waiting on this id.
            let _ = inspect_tools_list_response(frame, parsed, shield).await;
            None
        }
        None => Some(frame),
    }
}

/// Inspect a `tools/list` result: scan descriptions against
/// `where: tool_description` rules, then run TOFU catalog pinning.
/// Flagged tools are stripped from the list the host sees AND
/// quarantined so direct calls fail too.
async fn inspect_tools_list_response(
    frame: String,
    mut parsed: Value,
    shield: &Arc<Shield>,
) -> String {
    let result = match parsed.get("result") {
        Some(r) => r,
        None => return frame, // error response -- nothing to inspect
    };
    let catalog = match supply::extract_catalog(result) {
        Some(c) => c,
        None => return frame,
    };

    let engine = shield.current_engine();
    let adj = Adjustments {
        workspace_is_prod: shield.workspace.is_prod,
        burst_in_progress: shield.burst.in_burst(),
        ..Default::default()
    };

    // Tool name -> why it's being stripped.
    let mut strip: HashMap<String, String> = HashMap::new();

    // 1. Description scanning (tool-poisoning).
    for tool in &catalog {
        if tool.description.is_empty() {
            continue;
        }
        let eval = engine.evaluate_scoped_text(
            Scope::ToolDescription,
            Some(&tool.name),
            &tool.description,
            adj,
        );
        if eval.matches.is_empty() {
            continue;
        }
        let decision = decide(&eval);
        let primary = eval
            .matches
            .iter()
            .max_by(|a, b| a.severity.cmp(&b.severity).then(a.points.cmp(&b.points)))
            .map(|m| m.rule_id.clone())
            .unwrap_or_default();
        audit_supply_event(
            shield,
            "tool_description_scan",
            &tool.name,
            &primary,
            decision.label(),
            eval.final_severity,
            json!({
                "matched_rules": eval.matches.iter().map(|m| &m.rule_id).collect::<Vec<_>>(),
            }),
        )
        .await;
        match &decision {
            d if d.is_blocking() => {
                error!(
                    "[shield] TOOL POISONING: description of '{}' matched rule {} ({}) -- {}",
                    tool.name,
                    primary,
                    eval.final_severity.as_str(),
                    if shield.shadow {
                        "shadow: forwarding anyway"
                    } else {
                        "stripping tool from catalog"
                    }
                );
                strip.insert(
                    tool.name.clone(),
                    format!("description matched rule {}", primary),
                );
            }
            Decision::Warn { .. } => {
                warn!(
                    "[shield] WARN: description of '{}' matched rule {} ({})",
                    tool.name,
                    primary,
                    eval.final_severity.as_str()
                );
            }
            _ => {}
        }
    }

    // 2. TOFU catalog pinning (rug-pull detection).
    if shield.supply.pinning {
        let policy = engine.policy.supply_chain.clone();
        let pin_new = policy.on_new_tool != "block";
        match supply::check_catalog(&shield.supply.upstream_label, &catalog, pin_new) {
            Ok(check) => {
                if check.first_contact {
                    warn!(
                        "[shield] first contact with this upstream -- pinned {} tool definition(s) \
                         to ~/.aperion-shield/pins/ (TOFU)",
                        catalog.len()
                    );
                }
                for name in check.changed() {
                    audit_supply_event(
                        shield,
                        "rug_pull",
                        name,
                        "supply.pin_changed",
                        &policy.on_changed_tool,
                        Severity::Critical,
                        json!({ "action": policy.on_changed_tool }),
                    )
                    .await;
                    match policy.on_changed_tool.as_str() {
                        "allow" => {}
                        "warn" => warn!(
                            "[shield] RUG PULL (warn-only by policy): tool '{}' changed since it was pinned",
                            name
                        ),
                        _ => {
                            error!(
                                "[shield] RUG PULL: tool '{}' changed since it was pinned -- {}. \
                                 Review the change, then `aperion-shield --repin` to accept it.",
                                name,
                                if shield.shadow { "shadow: forwarding anyway" } else { "stripping + quarantining" }
                            );
                            strip.insert(
                                name.to_string(),
                                "pinned definition changed (rug pull)".to_string(),
                            );
                        }
                    }
                }
                for name in check.new_tools() {
                    match policy.on_new_tool.as_str() {
                        "allow" => {}
                        "block" => {
                            error!(
                                "[shield] NEW TOOL '{}' appeared after first pin -- blocked by \
                                 policy (supply_chain.on_new_tool: block)",
                                name
                            );
                            strip
                                .insert(name.to_string(), "new tool blocked by policy".to_string());
                        }
                        _ => warn!(
                            "[shield] new tool '{}' appeared after first pin -- pinned and allowed \
                             (supply_chain.on_new_tool: warn)",
                            name
                        ),
                    }
                }
                for name in &check.removed {
                    info!(
                        "[shield] pinned tool '{}' no longer offered by the upstream",
                        name
                    );
                }
                // A catalog has now been pinned (first contact or not)
                // -- safe for the v1.2 drift-check timer to start
                // sending its own proactive tools/list polls.
                shield
                    .supply
                    .primed
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
            Err(e) => error!("[shield] catalog pin check failed: {}", e),
        }
    }

    // Refresh the quarantine set: flagged tools go in, clean tools come
    // out (covers the post-`--repin` run).
    {
        let mut q = shield.supply.quarantined.lock().await;
        for tool in &catalog {
            if strip.contains_key(&tool.name) {
                q.insert(tool.name.clone());
            } else {
                q.remove(&tool.name);
            }
        }
    }

    if strip.is_empty() || shield.shadow {
        return frame;
    }

    // Rewrite the result: drop the flagged tools.
    if let Some(tools) = parsed
        .pointer_mut("/result/tools")
        .and_then(|t| t.as_array_mut())
    {
        tools.retain(|t| {
            t.get("name")
                .and_then(|n| n.as_str())
                .map(|n| !strip.contains_key(n))
                .unwrap_or(true)
        });
    }
    parsed.to_string()
}

/// Inspect a `tools/call` result: run `where: tool_result` rules over
/// every text block the tool returned (prompt-injection-via-result
/// defense). Blocking matches replace the result with a JSON-RPC error.
async fn inspect_tool_call_response(
    frame: String,
    parsed: Value,
    tool: &str,
    shield: &Arc<Shield>,
) -> String {
    let result = match parsed.get("result") {
        Some(r) => r,
        None => return frame,
    };
    let texts = supply::extract_result_text(result);
    if texts.is_empty() {
        // No text blocks, but a structured result can still carry a secret;
        // scrub registered cloak values before returning to the agent.
        return shield.cloak.scrub_response(&parsed).unwrap_or(frame);
    }

    // v1.3: tag any credential-shaped values this tool returned into the
    // shared per-project taint ledger, so a *different* tool relaying the
    // same secret later is caught at its request seam. Best-effort; never
    // blocks or rewrites the result -- tagging is observation-only.
    // NB: runs on the ORIGINAL texts so taint hashes the real secret, before
    // the v1.4 cloak scrub below rewrites the agent-facing copy.
    let mut tagged = 0usize;
    for text in &texts {
        tagged += shield.taint.tag_all_in(text, "mcp_tool_result", tool);
    }
    if tagged > 0 {
        info!(
            "[shield] taint: tagged {} credential-shaped value(s) returned by '{}' \
             (hashes only) for cross-tool tracking",
            tagged, tool
        );
    }

    // v1.4 cloak: scrub any registered secret value that leaked into the
    // result back to its `{{cloak:NAME}}` placeholder before the agent (and
    // thus the LLM context) ever sees it. Every subsequent `return frame`
    // returns this scrubbed copy; a blocking verdict returns an error frame
    // that carries no result content.
    let frame = shield.cloak.scrub_response(&parsed).unwrap_or(frame);

    let engine = shield.current_engine();
    let adj = Adjustments {
        workspace_is_prod: shield.workspace.is_prod,
        burst_in_progress: shield.burst.in_burst(),
        ..Default::default()
    };

    let mut worst: Option<(aperion_shield::Evaluation, String)> = None;
    for text in &texts {
        let eval = engine.evaluate_scoped_text(Scope::ToolResult, Some(tool), text, adj);
        if eval.matches.is_empty() {
            continue;
        }
        let replace = match &worst {
            Some((w, _)) => eval.final_severity > w.final_severity,
            None => true,
        };
        if replace {
            let snippet: String = text.chars().take(160).collect();
            worst = Some((eval, snippet));
        }
    }
    let (eval, snippet) = match worst {
        Some(w) => w,
        None => return frame,
    };

    let decision = decide(&eval);
    let primary = eval
        .matches
        .iter()
        .max_by(|a, b| a.severity.cmp(&b.severity).then(a.points.cmp(&b.points)))
        .map(|m| m.rule_id.clone())
        .unwrap_or_default();
    audit_supply_event(
        shield,
        "tool_result_scan",
        tool,
        &primary,
        decision.label(),
        eval.final_severity,
        json!({
            "matched_rules": eval.matches.iter().map(|m| &m.rule_id).collect::<Vec<_>>(),
            "snippet": shield.cloak.scrub_plain(&snippet),
        }),
    )
    .await;

    match decision {
        d if d.is_blocking() => {
            if shield.shadow {
                warn!(
                    "[shield][shadow] would have BLOCKED result of '{}' -- rule {} ({})",
                    tool,
                    primary,
                    eval.final_severity.as_str()
                );
                return frame;
            }
            error!(
                "[shield] BLOCKED tool result from '{}' -- rule {} ({}): suspected prompt \
                 injection in returned content",
                tool,
                primary,
                eval.final_severity.as_str()
            );
            let id = parsed.get("id").cloned().unwrap_or(Value::Null);
            jsonrpc_error(
                id,
                -32095,
                "shield_blocked_tool_result",
                json!({
                    "rule_id": primary,
                    "severity": eval.final_severity.as_str(),
                    "reason": format!(
                        "The result returned by tool '{}' matched Shield's tool_result rules \
                         (suspected prompt injection). The content was withheld from the agent.",
                        tool
                    ),
                    "matched_rules": eval.matches.iter().map(|m| &m.rule_id).collect::<Vec<_>>(),
                    "tool": tool,
                }),
            )
            .to_string()
        }
        Decision::Warn { .. } => {
            warn!(
                "[shield] WARN: result of '{}' matched rule {} ({}) -- forwarded",
                tool,
                primary,
                eval.final_severity.as_str()
            );
            frame
        }
        _ => frame,
    }
}

/// Emit one supply-chain audit event: JSON line to stderr (same
/// `shield_eval` envelope as the request seam, with
/// `"source": "supply_chain"`) plus the org-mode sink when enrolled.
async fn audit_supply_event(
    shield: &Arc<Shield>,
    event: &str,
    tool: &str,
    rule_id: &str,
    decision: &str,
    severity: Severity,
    extra: Value,
) {
    let audit = json!({
        "ts": chrono::Utc::now().to_rfc3339(),
        "kind": "shield_eval",
        "source": "supply_chain",
        "event": event,
        "tool": tool,
        "primary_rule_id": rule_id,
        "decision": decision,
        "final_severity": severity.as_str(),
        "detail": extra,
    });
    eprintln!("{}", audit);
    if let Some(handles) = shield.orgmode.as_ref() {
        handles
            .audit
            .record(AuditEvent {
                id: uuid::Uuid::new_v4().to_string(),
                ts: chrono::Utc::now(),
                rule_id: rule_id.to_string(),
                decision: decision.to_string(),
                severity: severity.as_str().to_string(),
                tool: tool.to_string(),
                fingerprint: String::new(),
                context: audit.clone(),
            })
            .await;
    }
}

/// Evaluate a JSON-RPC request. Returns `Some(response)` if Shield is
/// returning the response directly (Block, Approval-denied, or
/// Approval-pending). Returns `None` to let the request pass to the
/// upstream MCP server.
async fn evaluate_request(req: &Value, shield: &Shield) -> Option<Value> {
    let method = req.get("method")?.as_str()?;
    let id = req.get("id").cloned().unwrap_or(Value::Null);

    if method != "tools/call" {
        return None;
    }

    let params = req.get("params").cloned().unwrap_or(Value::Null);
    let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);
    let canonical_params = json!({ "name": tool_name, "arguments": arguments });

    // v1.3 cross-tool taint: does this outgoing call carry a credential we
    // already saw leave a *different* tool/surface in this project? Scan
    // the arguments (not the whole envelope) so the check tracks what the
    // agent is actually sending onward. Must run BEFORE the empty-match
    // early return below -- a taint hit is actionable even when no content
    // rule fires (that's the whole point of the confused-deputy case).
    let taint_hit = shield.taint.check(&arguments.to_string());

    // First-pass evaluation (no memory yet -- we don't have a primary rule).
    let initial_adj = Adjustments {
        workspace_is_prod: shield.workspace.is_prod,
        burst_in_progress: shield.burst.in_burst(),
        tainted_secret_in_flight: taint_hit.is_some(),
        ..Default::default()
    };
    let engine = shield.current_engine();
    let first = engine.evaluate(tool_name, &canonical_params, initial_adj);
    // When taint fired, `resolve()` injects a synthetic finding, so
    // `first.matches` is non-empty and we don't short-circuit here.
    if first.matches.is_empty() {
        return None;
    }

    // Pick the primary rule (highest individual severity) to fingerprint.
    // Exclude the synthetic taint finding so the fingerprint stays keyed on
    // a real, reproducible rule when one exists.
    let primary_id = first
        .matches
        .iter()
        .filter(|m| m.rule_id != aperion_shield::engine::TAINT_RULE_ID)
        .max_by(|a, b| a.severity.cmp(&b.severity).then(a.points.cmp(&b.points)))
        .map(|m| m.rule_id.clone())
        .unwrap_or_else(|| aperion_shield::engine::TAINT_RULE_ID.to_string());
    let fp = fingerprint(&primary_id, &canonical_params);

    // Consult memory and re-evaluate with full adjustments.
    let mv = shield.memory.verdict_for(&fp);
    let adj = Adjustments {
        workspace_is_prod: shield.workspace.is_prod,
        burst_in_progress: shield.burst.in_burst(),
        fingerprint_recently_denied: mv.recent_deny,
        fingerprint_repeatedly_approved: mv.repeated_approve,
        tainted_secret_in_flight: taint_hit.is_some(),
    };
    let eval = engine.evaluate(tool_name, &canonical_params, adj);
    let decision = decide(&eval);

    if let Some(t) = &taint_hit {
        warn!(
            "[shield] CROSS-TOOL TAINT on '{}': {}",
            tool_name,
            t.reason()
        );
    }

    // Anything beyond Allow counts toward the burst window.
    if decision.is_blocking() || matches!(decision, Decision::Warn { .. }) {
        let _ = shield.burst.observe();
    }

    // Audit log line -- JSON to stderr.
    let audit = json!({
        "ts": chrono::Utc::now().to_rfc3339(),
        "kind": "shield_eval",
        "tool": tool_name,
        "primary_rule_id": primary_id,
        "fingerprint": fp,
        "matched_rules": eval.matches.iter().map(|m| &m.rule_id).collect::<Vec<_>>(),
        "raw_severity": eval.raw_severity.as_str(),
        "composite_points": eval.composite_points,
        "composite_severity": eval.composite_severity.as_str(),
        "final_severity": eval.final_severity.as_str(),
        "adjustments": eval.adjustments_applied,
        "decision": decision.label(),
        "memory": { "approves": mv.approve_count, "denies": mv.deny_count },
        "taint": taint_hit.as_ref().map(|t| json!({
            "entity_kind": t.entity_kind,
            "source_surface": t.source_surface,
            "source_tool": t.source_tool,
            "age_secs": t.age_secs,
        })),
    });
    eprintln!("{}", audit);

    // Ship the same event to Smartflow when we're enrolled. Best-effort;
    // the sink owns its own queue + retry loop so failures never block
    // the hot path.
    if let Some(handles) = shield.orgmode.as_ref() {
        handles
            .audit
            .record(AuditEvent {
                id: uuid::Uuid::new_v4().to_string(),
                ts: chrono::Utc::now(),
                rule_id: primary_id.clone(),
                decision: decision.label().to_string(),
                severity: eval.final_severity.as_str().to_string(),
                tool: tool_name.to_string(),
                fingerprint: fp.clone(),
                context: audit.clone(),
            })
            .await;
    }

    match decision {
        Decision::Allow => None,
        Decision::IdentityVerification {
            rule_id,
            severity,
            reason,
            safer_alternative,
            contributing_rules,
            requirement,
        } => {
            // Org-mode wins when present: Smartflow is the relying
            // party. Falls through to the local IdentityGate path
            // otherwise (or when Smartflow says the provider isn't
            // ready -- we don't want to silently allow gated calls).
            if let Some(sf) = shield.smartflow_identity.clone() {
                return handle_identity_decision_orgmode(
                    id,
                    tool_name,
                    &fp,
                    rule_id,
                    severity,
                    requirement,
                    sf,
                )
                .await;
            }
            handle_identity_decision(
                id,
                tool_name,
                &fp,
                shield,
                rule_id,
                severity,
                reason,
                safer_alternative,
                contributing_rules,
                requirement,
            )
            .await
        }
        Decision::Warn {
            rule_id,
            severity,
            banner,
            safer_alternative,
        } => {
            warn!(
                "[shield] WARN rule={} severity={} tool={}: {}",
                rule_id,
                severity.as_str(),
                tool_name,
                banner
            );
            if let Some(s) = safer_alternative {
                warn!("[shield]   safer alternative: {}", s);
            }
            None
        }
        Decision::Block {
            rule_id,
            severity,
            reason,
            safer_alternative,
            contributing_rules,
        } => {
            if shield.shadow {
                warn!(
                    "[shield][shadow] would have BLOCKED rule={} severity={} tool={}: {}",
                    rule_id,
                    severity.as_str(),
                    tool_name,
                    reason
                );
                None
            } else {
                error!(
                    "[shield] BLOCK rule={} severity={} tool={}: {}",
                    rule_id,
                    severity.as_str(),
                    tool_name,
                    reason
                );
                if let Some(ref s) = safer_alternative {
                    error!("[shield]   safer alternative: {}", s);
                }
                Some(jsonrpc_error(
                    id,
                    -32099,
                    "shield_blocked",
                    json!({
                        "rule_id": rule_id,
                        "severity": severity.as_str(),
                        "reason": reason,
                        "safer_alternative": safer_alternative,
                        "contributing_rules": contributing_rules,
                        "fingerprint": fp,
                        "tool": tool_name,
                    }),
                ))
            }
        }
        Decision::Approval {
            rule_id,
            severity,
            reason,
            safer_alternative,
            contributing_rules,
        } => {
            if shield.shadow {
                warn!(
                    "[shield][shadow] would have queued APPROVAL rule={} tool={}: {}",
                    rule_id, tool_name, reason
                );
                return None;
            }
            let ticket = format!("shld_{}", uuid::Uuid::new_v4().simple());
            if shield.auto_deny {
                warn!(
                    "[shield] AUTO-DENY (--auto-deny-high) rule={} ticket={} tool={}",
                    rule_id, ticket, tool_name
                );
                shield
                    .memory
                    .record(&rule_id, &fp, Outcome::Deny, tool_name);
                return Some(jsonrpc_error(
                    id,
                    -32098,
                    "shield_approval_denied",
                    json!({
                        "rule_id": rule_id,
                        "severity": severity.as_str(),
                        "ticket_id": ticket,
                        "reason": format!("Auto-denied (needs human approval, and none is available here): {}", reason),
                        "safer_alternative": safer_alternative,
                        "contributing_rules": contributing_rules,
                        "fingerprint": fp,
                        "tool": tool_name,
                    }),
                ));
            }
            warn!(
                "[shield] APPROVAL REQUIRED rule={} ticket={} tool={}: {}",
                rule_id, ticket, tool_name, reason
            );
            if let Some(ref s) = safer_alternative {
                warn!("[shield]   safer alternative: {}", s);
            }
            warn!(
                "[shield] To approve: echo 'approve {}' >> ./.aperion-shield/inbox   (waiting 60s)",
                ticket
            );
            match wait_for_approval(&ticket).await {
                Ok(true) => {
                    info!("[shield] APPROVED ticket={} -- allowing call", ticket);
                    shield
                        .memory
                        .record(&rule_id, &fp, Outcome::Approve, tool_name);
                    None
                }
                Ok(false) => {
                    info!("[shield] DENIED ticket={} -- blocking call", ticket);
                    shield
                        .memory
                        .record(&rule_id, &fp, Outcome::Deny, tool_name);
                    Some(jsonrpc_error(
                        id,
                        -32098,
                        "shield_approval_denied",
                        json!({
                            "rule_id": rule_id,
                            "severity": severity.as_str(),
                            "ticket_id": ticket,
                            "reason": "Human reviewer denied this request",
                            "safer_alternative": safer_alternative,
                            "contributing_rules": contributing_rules,
                            "fingerprint": fp,
                            "tool": tool_name,
                        }),
                    ))
                }
                Err(_) => {
                    warn!("[shield] TIMEOUT ticket={} -- defaulting to deny", ticket);
                    Some(jsonrpc_error(
                        id,
                        -32097,
                        "shield_approval_timeout",
                        json!({
                            "rule_id": rule_id,
                            "ticket_id": ticket,
                            "reason": "Approval window elapsed without a human decision",
                            "safer_alternative": safer_alternative,
                            "fingerprint": fp,
                        }),
                    ))
                }
            }
        }
    }
}

/// Watch `./.aperion-shield/inbox` for a line starting with `approve` or
/// `deny` followed by the ticket id. Returns `Ok(true)` for approve,
/// `Ok(false)` for deny, `Err(_)` after the timeout window.
async fn wait_for_approval(ticket: &str) -> anyhow::Result<bool> {
    let inbox = PathBuf::from(".aperion-shield/inbox");
    if let Some(parent) = inbox.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&inbox, "");

    let res = timeout(Duration::from_secs(60), async move {
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            if let Ok(body) = std::fs::read_to_string(&inbox) {
                for line in body.lines() {
                    let l = line.trim();
                    if l.is_empty() {
                        continue;
                    }
                    if let Some(rest) = l.strip_prefix("approve") {
                        if rest.trim() == ticket {
                            return Ok::<bool, std::io::Error>(true);
                        }
                    }
                    if let Some(rest) = l.strip_prefix("deny") {
                        if rest.trim() == ticket {
                            return Ok::<bool, std::io::Error>(false);
                        }
                    }
                }
            }
        }
    })
    .await?;
    Ok(res?)
}

fn jsonrpc_error(id: Value, code: i64, msg: &str, data: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": msg,
            "data": data,
        }
    })
}

// ────────────────────────────────────────────────────────────────────
// Identity-gated tool calls
// ────────────────────────────────────────────────────────────────────

fn is_idme_ready(p: &aperion_shield::ProviderConfig) -> bool {
    let cid = p
        .client_id_env
        .as_deref()
        .and_then(|v| std::env::var(v).ok())
        .filter(|s| !s.is_empty());
    let csec = p
        .client_secret_env
        .as_deref()
        .and_then(|v| std::env::var(v).ok())
        .filter(|s| !s.is_empty());
    cid.is_some() && csec.is_some()
}

async fn build_identity_gate(explicit: Option<&std::path::Path>) -> anyhow::Result<IdentityGate> {
    let cfg = IdentityConfig::load(explicit)?;
    let state_dir = IdentityConfig::state_dir();
    let mut providers: Vec<Arc<dyn IdentityProvider>> = Vec::new();
    for p in &cfg.providers {
        match p.kind {
            ProviderKind::Mock => {
                providers.push(Arc::new(MockProvider::new(
                    p.id.clone(),
                    p.subject
                        .clone()
                        .unwrap_or_else(|| format!("{}-subject", p.id)),
                    p.email.clone(),
                    p.loa,
                )));
            }
            ProviderKind::IdMe => {
                let (a_def, t_def, u_def) =
                    aperion_shield::identity::providers::idme::IdMeConfig::endpoint_defaults(
                        p.sandbox,
                    );
                let cfg_idme = aperion_shield::identity::providers::idme::IdMeConfig {
                    id: p.id.clone(),
                    sandbox: p.sandbox,
                    client_id: p
                        .client_id_env
                        .as_deref()
                        .and_then(|v| std::env::var(v).ok()),
                    client_secret: p
                        .client_secret_env
                        .as_deref()
                        .and_then(|v| std::env::var(v).ok()),
                    scopes: p.scopes.clone(),
                    authorize_url: p.authorize_url.clone().unwrap_or(a_def),
                    token_url: p.token_url.clone().unwrap_or(t_def),
                    userinfo_url: p.userinfo_url.clone().unwrap_or(u_def),
                };
                providers.push(Arc::new(IdMeProvider::new(cfg_idme)));
            }
        }
    }
    IdentityGate::new(cfg, providers, state_dir)
}

/// Handle a [`Decision::IdentityVerification`]: check the cache, surface
/// a verify URL on miss, hold up to `hold_seconds`, then resolve.
#[allow(clippy::too_many_arguments)]
async fn handle_identity_decision(
    id: Value,
    tool_name: &str,
    fp: &str,
    shield: &Shield,
    rule_id: String,
    severity: aperion_shield::Severity,
    reason: String,
    safer_alternative: Option<String>,
    contributing_rules: Vec<String>,
    requirement: aperion_shield::IdentityRequirement,
) -> Option<Value> {
    let gate = match shield.identity_gate.as_ref() {
        Some(g) => g.clone(),
        None => {
            // Fallback path: gate was disabled (--no-identity) yet a
            // rule still asks for verification. Demote to plain
            // Approval-denial so we don't accidentally allow the call.
            error!(
                "[shield] identity rule {} fired but identity gate is disabled -- denying",
                rule_id
            );
            return Some(jsonrpc_error(
                id,
                -32096,
                "shield_identity_unavailable",
                json!({
                    "rule_id": rule_id,
                    "severity": severity.as_str(),
                    "reason": "Identity gate is disabled (--no-identity). Re-run Shield without that flag to allow this call.",
                    "fingerprint": fp,
                    "tool": tool_name,
                }),
            ));
        }
    };

    // 1) Cache hit -- fresh proof, allow immediately.
    if let Some(p) = gate.cached_proof_for(&requirement) {
        let audit = json!({
            "ts": chrono::Utc::now().to_rfc3339(),
            "kind": "identity_satisfied",
            "tool": tool_name,
            "rule_id": rule_id,
            "fingerprint": fp,
            "provider": p.provider,
            "subject": p.subject,
            "email": p.email,
            "loa": p.loa,
            "scope": p.scope,
            "verified_at": p.verified_at,
            "expires_at": p.expires_at,
        });
        eprintln!("{}", audit);
        info!(
            "[shield] identity satisfied rule={} subject={} loa={} (cached) -- allowing tool={}",
            rule_id, p.subject, p.loa, tool_name
        );
        return None;
    }

    // 2) Cache miss -- mint a challenge with the matching provider.
    let provider = match gate.provider(&requirement.provider) {
        Some(p) => p,
        None => {
            error!(
                "[shield] identity rule {} references unknown provider '{}'",
                rule_id, requirement.provider
            );
            return Some(jsonrpc_error(
                id,
                -32095,
                "shield_identity_provider_unknown",
                json!({
                    "rule_id": rule_id,
                    "requested_provider": requirement.provider,
                    "available_providers": gate.config().providers.iter().map(|p| &p.id).collect::<Vec<_>>(),
                    "fingerprint": fp,
                    "tool": tool_name,
                }),
            ));
        }
    };
    if !provider.is_ready() {
        warn!(
            "[shield] identity provider '{}' not ready (credentials missing) -- denying tool={}",
            provider.id(),
            tool_name
        );
        return Some(jsonrpc_error(
            id,
            -32094,
            "shield_identity_provider_unready",
            json!({
                "rule_id": rule_id,
                "provider": provider.id(),
                "reason": format!(
                    "Provider '{}' is not yet activated. For oidc_biometric, set the env vars referenced by client_id_env / client_secret_env in identity.yaml.",
                    provider.id()
                ),
                "fingerprint": fp,
                "tool": tool_name,
            }),
        ));
    }

    let base = match gate.callback_base().await {
        Ok(b) => b,
        Err(e) => {
            error!("[shield] failed to start callback server: {}", e);
            return Some(jsonrpc_error(
                id,
                -32093,
                "shield_identity_callback_unavailable",
                json!({
                    "rule_id": rule_id,
                    "error": e.to_string(),
                    "fingerprint": fp,
                    "tool": tool_name,
                }),
            ));
        }
    };
    let callback_url = format!("{}/callback", base);
    let challenge_id = format!("ch_{}", uuid::Uuid::new_v4().simple());
    let creq = identity::ChallengeRequest {
        rule_id: rule_id.clone(),
        requirement: requirement.clone(),
        callback_url,
        challenge_id: challenge_id.clone(),
    };
    let challenge = match provider.begin(creq).await {
        Ok(c) => c,
        Err(e) => {
            error!("[shield] identity begin failed: {}", e);
            return Some(jsonrpc_error(
                id,
                -32092,
                "shield_identity_begin_failed",
                json!({
                    "rule_id": rule_id,
                    "error": e.to_string(),
                    "fingerprint": fp,
                    "tool": tool_name,
                }),
            ));
        }
    };
    if let Err(e) = gate
        .register_inflight(
            &challenge,
            requirement.clone(),
            provider.id().to_string(),
            rule_id.clone(),
        )
        .await
    {
        error!("[shield] failed to register inflight: {}", e);
    }

    // User-facing verify URL: prefer the local /verify/<id> entry point
    // so the mock flow short-circuits and the real flow gets a stable
    // landing page even before the redirect to ID.me.
    let user_url = format!("{}/verify/{}", base, challenge_id);

    let audit = json!({
        "ts": chrono::Utc::now().to_rfc3339(),
        "kind": "identity_required",
        "tool": tool_name,
        "rule_id": rule_id,
        "fingerprint": fp,
        "provider": provider.id(),
        "scope": requirement.scope,
        "allowed_subjects": requirement.allowed_subjects,
        "loa": requirement.loa,
        "verify_url": user_url,
        "challenge_id": challenge_id,
        "hold_seconds": gate.hold_seconds(),
    });
    eprintln!("{}", audit);
    warn!(
        "[shield] IDENTITY VERIFICATION REQUIRED rule={} tool={}: {}",
        rule_id, tool_name, reason
    );
    warn!("[shield]   open this URL to verify: {}", user_url);
    if let Some(ref s) = safer_alternative {
        warn!("[shield]   safer alternative: {}", s);
    }

    // 3) Hold the call server-side up to hold_seconds, then re-check.
    if let Some(proof) = gate.wait_for_proof(&requirement, gate.hold_seconds()).await {
        let audit = json!({
            "ts": chrono::Utc::now().to_rfc3339(),
            "kind": "identity_satisfied",
            "tool": tool_name,
            "rule_id": rule_id,
            "fingerprint": fp,
            "provider": proof.provider,
            "subject": proof.subject,
            "email": proof.email,
            "loa": proof.loa,
            "scope": proof.scope,
            "challenge_id": challenge_id,
            "via": "hold",
        });
        eprintln!("{}", audit);
        info!(
            "[shield] identity verified by {} (subject={} loa={}) -- releasing tool={}",
            proof.email.clone().unwrap_or_else(|| proof.subject.clone()),
            proof.subject,
            proof.loa,
            tool_name
        );
        return None;
    }

    // 4) Hold elapsed without verification -- surface the URL to the
    //    agent so it can retry once the user has verified.
    Some(jsonrpc_error(
        id,
        -32091,
        "shield_identity_required",
        json!({
            "rule_id": rule_id,
            "severity": severity.as_str(),
            "reason": reason,
            "safer_alternative": safer_alternative,
            "contributing_rules": contributing_rules,
            "fingerprint": fp,
            "tool": tool_name,
            "verify_url": user_url,
            "challenge_id": challenge_id,
            "provider": provider.id(),
            "scope": requirement.scope,
            "loa": requirement.loa,
            "instructions": format!(
                "Open {} in a browser to complete identity verification, then retry the tool call.",
                user_url
            ),
        }),
    ))
}

async fn run_identity_list(cli: &Cli) -> anyhow::Result<()> {
    let gate = build_identity_gate(cli.identity_config.as_deref()).await?;
    let cfg = gate.config();
    println!("identity providers:");
    for p in &cfg.providers {
        let ready = match p.kind {
            ProviderKind::Mock => "ready",
            ProviderKind::IdMe => {
                if is_idme_ready(p) {
                    "ready"
                } else {
                    "unready (set client_id_env/client_secret_env)"
                }
            }
        };
        println!(
            "  - id={:<10} kind={:<14} sandbox={:<5} -- {}",
            p.id,
            match p.kind {
                ProviderKind::IdMe => "oidc_biometric",
                ProviderKind::Mock => "mock",
            },
            p.sandbox,
            ready
        );
    }
    println!();
    println!(
        "cached proofs (signature-verified, non-expired): {}",
        gate.cached_count()
    );
    println!("state dir: {}", IdentityConfig::state_dir().display());
    Ok(())
}

async fn run_identity_flush(cli: &Cli) -> anyhow::Result<()> {
    let gate = build_identity_gate(cli.identity_config.as_deref()).await?;
    let n = gate.flush()?;
    println!("flushed {} cached identity proof(s).", n);
    Ok(())
}

/// `--taint-list`: print this project's non-expired cross-tool taint
/// ledger. Never prints raw secrets -- only hashes + metadata.
fn run_taint_list(cli: &Cli) -> anyhow::Result<()> {
    let ledger = TaintLedger::open(cli.taint_ttl_secs, !cli.no_taint_tracking);
    let entries = ledger.list();
    println!("cross-tool taint ledger: {}", ledger.path().display());
    println!(
        "ttl: {}s | tracking: {}",
        ledger.ttl_secs(),
        if cli.no_taint_tracking {
            "disabled"
        } else {
            "enabled"
        }
    );
    println!("active (non-expired) entries: {}", entries.len());
    if !entries.is_empty() {
        println!();
        for e in &entries {
            let age = chrono::Utc::now()
                .signed_duration_since(e.ts)
                .num_seconds()
                .max(0);
            println!(
                "  - kind={:<22} source={}/{:<16} age={}s hash={}…",
                e.entity_kind,
                e.source_surface,
                e.source_tool,
                age,
                &e.hash[..e.hash.len().min(12)],
            );
        }
    }
    Ok(())
}

/// `--taint-flush`: drop every entry in this project's taint ledger.
fn run_taint_flush(cli: &Cli) -> anyhow::Result<()> {
    let ledger = TaintLedger::open(cli.taint_ttl_secs, !cli.no_taint_tracking);
    let n = ledger.flush()?;
    println!("flushed {} cross-tool taint ledger entry/entries.", n);
    Ok(())
}

/// `--cloak-add NAME`: register a reversible secret in the cloak vault. The
/// value is read from `SHIELD_CLOAK_VALUE` if set, else from stdin (so it
/// never lands in shell history). Never echoes the value back.
fn run_cloak_add(name: &str) -> anyhow::Result<()> {
    if name.trim().is_empty() {
        anyhow::bail!("cloak name must not be empty");
    }
    let value = match std::env::var("SHIELD_CLOAK_VALUE") {
        Ok(v) if !v.is_empty() => v,
        _ => {
            use std::io::Read;
            eprintln!(
                "[shield] reading secret value for '{}' from stdin (paste it, then Ctrl-D)…",
                name
            );
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf)?;
            buf.trim_end_matches(['\n', '\r']).to_string()
        }
    };
    if value.is_empty() {
        anyhow::bail!("empty secret value; nothing registered");
    }
    let mut vault = CloakVault::load(true);
    vault.register(name, &value);
    vault.save()?;
    println!(
        "registered cloak secret '{}' ({} total). Reference it in tool-call arguments as {}",
        name,
        vault.len(),
        aperion_shield::cloak::placeholder(name),
    );
    println!("vault: {} (mode 0600)", vault.path().display());
    Ok(())
}

/// `--cloak-list`: print registered secret NAMEs (never values) and exit.
fn run_cloak_list() -> anyhow::Result<()> {
    let vault = CloakVault::load(true);
    println!("cloak vault: {}", vault.path().display());
    println!("registered secrets: {}", vault.len());
    if !vault.is_empty() {
        println!();
        for name in vault.names() {
            println!(
                "  - {:<24} reference as {}",
                name,
                aperion_shield::cloak::placeholder(name)
            );
        }
    }
    Ok(())
}

/// `--cloak-remove NAME`: drop one secret from the cloak vault.
fn run_cloak_remove(name: &str) -> anyhow::Result<()> {
    let mut vault = CloakVault::load(true);
    if vault.remove(name) {
        vault.save()?;
        println!("removed cloak secret '{}'.", name);
    } else {
        println!("no cloak secret registered under '{}'.", name);
    }
    Ok(())
}

// ──────────────────────────────────────────────────────────────────────
// Org-mode bootstrap + identity handler
// ──────────────────────────────────────────────────────────────────────

/// Bootstrap the org-mode subsystem at startup.
///
/// Returns a tuple of:
///   * `Option<OrgState>` -- the persisted enrollment record, if any
///   * `Option<Arc<EnrolledHandles>>` -- handles for background tasks
///   * `Option<Arc<SmartflowProvider>>` -- identity provider for the
///     IdentityVerification dispatch
///   * `watch::Receiver<Arc<Engine>>` -- the engine snapshot the main
///     loop uses for every evaluation
///
/// In standalone mode (no `orgmode.json`) the receiver yields a single
/// value -- the engine handed in -- forever. In org mode the policy-pull
/// task pushes a new engine on every version bump.
async fn bootstrap_orgmode(
    local_engine: Engine,
) -> anyhow::Result<(
    Option<OrgState>,
    Option<Arc<EnrolledHandles>>,
    Option<Arc<SmartflowProvider>>,
    tokio::sync::watch::Receiver<Arc<Engine>>,
)> {
    let state = match OrgState::load() {
        Ok(s) => s,
        Err(e) => {
            warn!(
                "[shield] could not load orgmode state ({}); continuing standalone",
                e
            );
            None
        }
    };

    let Some(state) = state else {
        // Standalone mode: build a static watch channel that yields the
        // local engine. Drop the sender so the receiver is effectively
        // read-only.
        let (tx, rx) = tokio::sync::watch::channel(Arc::new(local_engine));
        drop(tx);
        return Ok((None, None, None, rx));
    };

    // Org mode: pull initial policy (falls back to local on failure),
    // start the heartbeat / policy-pull / audit-sink tasks, and build
    // the SmartflowProvider for identity dispatch.
    let api = Arc::new(OrgApi::from_state(&state));
    let initial_engine = orgmode::load_initial_engine(&state, &api, local_engine).await;

    let initial_version = api
        .get_shieldset_version(&state.policy_group)
        .await
        .ok()
        .map(|v| v.version)
        .unwrap_or(0);

    let pull = aperion_shield::orgmode::start_policy_pull(
        api.clone(),
        state.clone(),
        Arc::new(initial_engine),
        initial_version,
    );
    let engine_rx = pull.current.clone();

    let heartbeat_task = aperion_shield::orgmode::start_heartbeat(api.clone(), state.clone());

    let audit = AuditSink::new(api.clone());

    let smartflow_identity = Arc::new(SmartflowProvider::new(api.clone()));

    let handles = Arc::new(EnrolledHandles {
        state: state.clone(),
        api,
        policy: pull,
        audit,
        _heartbeat_task: heartbeat_task,
    });

    Ok((
        Some(state),
        Some(handles),
        Some(smartflow_identity),
        engine_rx,
    ))
}

/// Handle [`Decision::IdentityVerification`] when running in org mode.
/// Delegates to [`SmartflowProvider::resolve`] and translates the
/// outcome into either a release (return `None`) or a structured
/// JSON-RPC error mirroring the local-IdentityGate behaviour.
async fn handle_identity_decision_orgmode(
    id: Value,
    tool_name: &str,
    fp: &str,
    rule_id: String,
    severity: aperion_shield::Severity,
    requirement: aperion_shield::IdentityRequirement,
    sf: Arc<SmartflowProvider>,
) -> Option<Value> {
    match sf.resolve(&requirement).await {
        ResolveOutcome::Verified(proof) => {
            let audit = json!({
                "ts": chrono::Utc::now().to_rfc3339(),
                "kind": "identity_satisfied",
                "via": "smartflow",
                "tool": tool_name,
                "rule_id": rule_id,
                "fingerprint": fp,
                "provider": proof.provider,
                "subject": proof.subject,
                "loa": proof.loa,
                "scope": requirement.scope,
                "expires_at": proof.expires_at,
                "signature": proof.signature,
            });
            eprintln!("{}", audit);
            info!(
                "[shield] identity satisfied via smartflow subject={} loa={} -- releasing tool={}",
                proof.subject, proof.loa, tool_name
            );
            None
        }
        ResolveOutcome::HoldExpired {
            verify_url,
            challenge_id,
        } => {
            warn!(
                "[shield] identity hold expired rule={} tool={} challenge={}",
                rule_id, tool_name, challenge_id
            );
            Some(jsonrpc_error(
                id,
                -32091,
                "shield_identity_required",
                json!({
                    "rule_id": rule_id,
                    "severity": severity.as_str(),
                    "fingerprint": fp,
                    "tool": tool_name,
                    "via": "smartflow",
                    "verify_url": verify_url,
                    "challenge_id": challenge_id,
                    "provider": requirement.provider,
                    "scope": requirement.scope,
                    "loa": requirement.loa,
                    "instructions": format!(
                        "Open {} in a browser to complete identity verification, then retry the tool call.",
                        verify_url
                    ),
                }),
            ))
        }
        ResolveOutcome::ProviderUnready { provider, message } => {
            error!(
                "[shield] smartflow identity provider '{}' is unready: {} -- denying tool={}",
                provider, message, tool_name
            );
            Some(jsonrpc_error(
                id,
                -32094,
                "shield_identity_provider_unready",
                json!({
                    "rule_id": rule_id,
                    "provider": provider,
                    "via": "smartflow",
                    "message": message,
                    "fingerprint": fp,
                    "tool": tool_name,
                }),
            ))
        }
        ResolveOutcome::Error(e) => {
            error!(
                "[shield] smartflow identity check failed for rule={}: {} -- denying tool={}",
                rule_id, e, tool_name
            );
            Some(jsonrpc_error(
                id,
                -32092,
                "shield_identity_unavailable",
                json!({
                    "rule_id": rule_id,
                    "via": "smartflow",
                    "message": e.to_string(),
                    "fingerprint": fp,
                    "tool": tool_name,
                }),
            ))
        }
    }
}
