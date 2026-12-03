//! `aperion-shield enroll` / `status` / `disenroll` subcommand handlers.
//!
//! Each is a small CLI helper. The actual long-lived org-mode tasks
//! (heartbeat, policy pull, audit sink) are started elsewhere from
//! `main.rs` when an enrollment record is present.

use anyhow::{anyhow, Context};

use super::client::{OrgApi, TokenEnrollResponse};
use super::state::OrgState;
use super::{device_identity, keystore};

/// Run `aperion-shield enroll`.
///
/// Args mirror the dashboard's "issue enrollment token" form:
///   * `smartflow_url` -- base URL of the smartflow control plane
///   * `token` -- the one-time enrollment token (printed in the
///     dashboard)
///   * `device_name` -- optional friendly name; defaults to hostname
///   * `user_email` -- optional; appears in audit rows + fleet view
pub async fn run_enroll(
    smartflow_url: &str,
    token: &str,
    device_name: Option<&str>,
    user_email: Option<&str>,
) -> anyhow::Result<()> {
    if smartflow_url.is_empty() {
        return Err(anyhow!(
            "--smartflow-url is required (e.g. https://smartflow.example.com)"
        ));
    }
    if token.is_empty() {
        return Err(anyhow!(
            "enrollment token is empty; ask your admin to issue one from the dashboard"
        ));
    }

    let fingerprint = OrgState::fingerprint();
    let name = device_name
        .map(|s| s.to_string())
        .unwrap_or_else(default_device_name);
    let platform = current_platform();

    eprintln!(
        "[shield] enrolling against {} (platform={}, device_name={})",
        smartflow_url, platform, name
    );

    let identity = device_identity::generate(&name).context("create device identity")?;
    let resp: TokenEnrollResponse = OrgApi::token_enroll(
        smartflow_url,
        token,
        &fingerprint,
        &name,
        &platform,
        user_email,
        &identity.csr_pem,
        &identity.signing_pubkey_hex(),
    )
    .await
    .context("token-enroll request failed")?;

    device_identity::save(
        &identity,
        resp.client_cert_pem.as_deref(),
        resp.ca_cert_pem.as_deref(),
        &resp.vkey,
    )
    .context("store device identity")?;

    let enroll_url = smartflow_url.trim().trim_end_matches('/').to_string();
    let control_plane = control_plane_url(&enroll_url, resp.client_cert_pem.is_some());
    let state = OrgState {
        smartflow_url: control_plane,
        vkey: String::new(),
        device_id: resp.device_id.clone(),
        policy_group: resp.policy_group.clone(),
        owner_email: user_email.map(|s| s.to_string()),
        enrolled_at: chrono::Utc::now().to_rfc3339(),
        platform,
        device_name: name,
        device_fingerprint: fingerprint,
        bundle_pubkey: resp.bundle_pubkey.clone().filter(|k| !k.is_empty()),
        operator_url: operator_url(&resp.proxy_url, &enroll_url),
    };
    state.save().context("save orgmode.json")?;

    eprintln!("[shield] enrolled successfully");
    eprintln!("[shield]   device_id    = {}", resp.device_id);
    eprintln!("[shield]   policy_group = {}", resp.policy_group);
    eprintln!("[shield]   control plane = {}", state.smartflow_url);
    if state.smartflow_url != enroll_url {
        eprintln!("[shield]   enroll used {enroll_url}; later calls use port 443");
    }
    match user_email {
        Some(email) => eprintln!("[shield]   owner email  = {email}"),
        None => eprintln!(
            "[shield]   owner email  = not set (portal shows token-enrolled@unknown; re-enroll with --enroll-email)"
        ),
    }
    eprintln!(
        "[shield]   vkey         = {}*** (stored in {})",
        &resp.vkey[..resp.vkey.len().min(12)],
        keystore::backend()
    );
    match &resp.client_cert_pem {
        Some(_) => eprintln!(
            "[shield]   client cert  = {}",
            device_identity::path(device_identity::CERT_FILE)?.display()
        ),
        None => eprintln!("[shield]   client cert  = none (this Smartflow has no device CA)"),
    }
    match super::OrgApi::from_state(&state).get_shieldset(&state.policy_group).await {
        Ok(signed) => {
            super::policy_cache::save(&signed)?;
            eprintln!("[shield]   org policy   = version {} cached for agent hooks", signed.version);
        }
        Err(e) => eprintln!(
            "[shield]   org policy   = not pulled yet ({e}); hooks ask on every call until the guard pulls it"
        ),
    }
    match super::claude_desktop::apply(&state) {
        Ok(path) => eprintln!("[shield]   claude desktop = {}", path.display()),
        Err(e) => eprintln!("[shield]   claude desktop = not written ({e})"),
    }
    eprintln!("[shield]");
    eprintln!(
        "[shield] next run of `aperion-shield -- <mcp-server>` will pull policy from {}",
        state.smartflow_url
    );
    Ok(())
}

/// Run `aperion-shield status`. Prints the current enrollment record
/// and probes the smartflow control plane for liveness + current
/// policy version.
pub async fn run_status() -> anyhow::Result<()> {
    let state = match OrgState::load()? {
        Some(s) => s,
        None => {
            println!("aperion-shield is NOT enrolled (running standalone).");
            println!();
            println!("To enroll, ask your Smartflow admin for a one-time token, then:");
            println!("  aperion-shield --enroll --smartflow-url <url> --token <token>");
            return Ok(());
        }
    };

    println!("aperion-shield enrollment");
    println!("  smartflow_url    = {}", state.smartflow_url);
    println!("  device_id        = {}", state.device_id);
    println!("  device_name      = {}", state.device_name);
    println!("  policy_group     = {}", state.policy_group);
    println!(
        "  owner_email      = {}",
        state.owner_email.clone().unwrap_or_else(|| "<none>".into())
    );
    println!("  enrolled_at      = {}", state.enrolled_at);
    println!("  platform         = {}", state.platform);
    println!("  device_fingerprint = {}", state.device_fingerprint);
    println!("  keystore         = {}", keystore::backend());
    println!(
        "  client cert      = {}",
        if device_identity::identity_pem().is_some() { "present" } else { "none" }
    );
    println!(
        "  policy signing   = {}",
        if state.bundle_pubkey.is_some() { "pinned" } else { "not pinned (enrolled before v1.22)" }
    );
    println!();

    let api = OrgApi::from_state(&state);
    match api.info().await {
        Ok(info) => {
            println!("smartflow control plane is reachable.");
            println!("  policy_version   = {}", info.policy_version);
            println!("  killswitch.on    = {}", info.killswitch.on);
            if let Some(r) = &info.killswitch.reason {
                println!("  killswitch.reason= {}", r);
            }
            println!("  server_time      = {}", info.server_time);
            println!("  identity_providers ({}):", info.identity_providers.len());
            for p in &info.identity_providers {
                println!(
                    "    - {:<8} {:<10} ready={} ({})",
                    p.id, p.kind, p.ready, p.display_name
                );
            }
        }
        Err(e) => {
            println!("smartflow control plane: UNREACHABLE ({})", e);
        }
    }
    Ok(())
}

/// Run `aperion-shield disenroll`. Just deletes the local record;
/// the dashboard `DELETE /api/enterprise/devices/{id}` revokes the
/// vkey server-side. Optionally calls that endpoint if the caller
/// passes `--revoke`.
pub async fn run_disenroll(revoke: bool) -> anyhow::Result<()> {
    let state = match OrgState::load()? {
        Some(s) => s,
        None => {
            println!("aperion-shield is not enrolled. Nothing to do.");
            return Ok(());
        }
    };
    if revoke {
        anyhow::bail!(
            "--revoke is no longer supported. An admin revokes the device in the Smartflow dashboard, then run --disenroll."
        );
    }
    match OrgApi::from_state(&state).device_revoked(&state.policy_group).await {
        Ok(true) => {}
        Ok(false) => anyhow::bail!(
            "this device is still active on {}. Ask your Smartflow admin to revoke device {} first.",
            state.smartflow_url,
            state.device_id
        ),
        Err(e) => anyhow::bail!(
            "couldn't confirm with {} that this device was revoked ({e}). Disenroll needs that confirmation.",
            state.smartflow_url
        ),
    }
    OrgState::remove()?;
    device_identity::clear()?;
    super::policy_cache::remove()?;
    println!("aperion-shield disenrolled (device was revoked; local record removed).");
    Ok(())
}

/// Enrollment may target the operator listener (`:444`), which does not
/// ask for a device certificate. Once the server issues one, Shield and
/// Claude Code move to 443, where that cert is checked. Claude Desktop
/// stays on the operator URL. A box with no device CA keeps the enroll URL.
pub fn control_plane_url(enroll_url: &str, issued_client_cert: bool) -> String {
    let trimmed = enroll_url.trim().trim_end_matches('/').to_string();
    if !issued_client_cert {
        return trimmed;
    }
    let Ok(url) = url::Url::parse(&trimmed) else {
        return trimmed;
    };
    if url.scheme() != "https" || url.port() != Some(444) {
        return trimmed;
    }
    let Some(host) = url.host_str() else {
        return trimmed;
    };
    // url 2.5 already brackets IPv6 in host_str(). Older builds did not.
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let path = url.path();
    let path = if path == "/" { "" } else { path };
    let query = url
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    format!("https://{host}{path}{query}")
}

/// Claude Desktop cannot present the device certificate, so its gateway
/// stays on the operator URL. `proxy_url` is that listener when the server
/// sends one. Otherwise keep an enroll URL that was already on port 444.
pub fn operator_url(proxy_url: &str, enroll_url: &str) -> Option<String> {
    let proxy = proxy_url.trim().trim_end_matches('/').to_string();
    if !proxy.is_empty() {
        return Some(proxy);
    }
    let enroll = enroll_url.trim().trim_end_matches('/');
    if enroll_port_444(enroll) {
        Some(enroll.to_string())
    } else {
        None
    }
}

fn enroll_port_444(url: &str) -> bool {
    url::Url::parse(url).ok().and_then(|u| u.port()) == Some(444)
}

fn current_platform() -> String {
    match std::env::consts::OS {
        "macos" => "macos".to_string(),
        "linux" => "linux".to_string(),
        "windows" => "windows".to_string(),
        other => other.to_string(),
    }
}

fn default_device_name() -> String {
    let host = std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .or_else(|| {
            std::process::Command::new("hostname")
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "shield-host".to_string());
    format!("{}-shield", host)
}

#[cfg(test)]
mod tests {
    use super::{control_plane_url, operator_url};

    #[test]
    fn enroll_on_444_moves_later_calls_to_443_when_a_cert_was_issued() {
        assert_eq!(
            control_plane_url("https://gw.example:444", true),
            "https://gw.example"
        );
        assert_eq!(
            control_plane_url("https://gw.example:444/", true),
            "https://gw.example"
        );
        assert_eq!(
            control_plane_url("https://[2001:db8::1]:444", true),
            "https://[2001:db8::1]"
        );
    }

    #[test]
    fn no_cert_keeps_the_enroll_port() {
        assert_eq!(
            control_plane_url("https://gw.example:444", false),
            "https://gw.example:444"
        );
    }

    #[test]
    fn other_ports_stay_put() {
        assert_eq!(
            control_plane_url("https://gw.example", true),
            "https://gw.example"
        );
        assert_eq!(
            control_plane_url("https://gw.example:443", true),
            "https://gw.example:443"
        );
        assert_eq!(
            control_plane_url("http://gw.example:444", true),
            "http://gw.example:444"
        );
    }

    #[test]
    fn desktop_keeps_the_operator_url() {
        assert_eq!(
            operator_url("https://gw.example:444", "https://gw.example:444"),
            Some("https://gw.example:444".into())
        );
        assert_eq!(
            operator_url("", "https://gw.example:444"),
            Some("https://gw.example:444".into())
        );
        assert_eq!(operator_url("", "https://gw.example"), None);
    }
}
