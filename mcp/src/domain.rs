//! Pure-Rust ProxySnare domain engine (zero async, `#![forbid(unsafe_code)]`,
//! 100% parity with ProxySnare v2.5.0 `presets.js`, `rate-limit.js`,
//! `polymorphic.js`, and `detector.js`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv6Addr};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::Value;

use crate::fs_jail::WorkspaceJail;
use crate::sanitize::{
    escape_html_attr, sanitize_untrusted_text, shell_quote_strict, validate_ban_file_arg,
    validate_base_path, validate_protected_path, validate_target_url,
};

pub const MAX_BAN_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_AUDIT_FILE_BYTES: u64 = 1024 * 1024;
pub const MAX_AUDIT_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_AUDIT_DEPTH: usize = 32;
pub const MAX_AUDIT_DIRS: usize = 4_096;
pub const MAX_AUDIT_ENTRIES: usize = 65_536;
const MAX_AUDIT_HIGH_FINDINGS: usize = 500;
const MAX_AUDIT_MED_FINDINGS: usize = 250;
const MAX_AUDIT_LOW_FINDINGS: usize = 250;
const MAX_EVAL_STRING_BYTES: usize = 4_096;
pub const MAX_TRACKED_SITES: usize = 64;
pub const MAX_BAN_ENTRIES_WARN: usize = 20_000;
pub const MAX_SUBNET_IPS: usize = 4_096;
pub const MAX_TIER_HISTOGRAM: usize = 64;
pub const MAX_WARNINGS: usize = 32;

#[derive(Debug, Clone, Serialize)]
pub struct ProxySnarePreset {
    pub mode: &'static str,
    pub threshold: u32,
    pub freshness_ms: u64,
    pub handshake_pow_bits: u8,
    pub bind_ip: bool,
    pub block_ai_crawlers: bool,
    pub block_console_eval: bool,
    pub block_cdp_active: bool,
    pub allow_devtools: bool,
    pub require_user_gesture_on_mutate: bool,
    pub require_signed_context: bool,
    pub require_guard_integrity: bool,
    pub ecdsa_handshake_auth: bool,
    pub sri: bool,
    pub user_gesture_window_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxySnareHardness {
    pub level: &'static str,
    pub pow_bits: u8,
    pub pow_step_bits: u8,
    pub max_pow_bits: u8,
    pub require_human_kinematics: bool,
    pub block_software_webgl: bool,
    pub require_gpu_timing: bool,
    pub gpu_timing_max_ms: u32,
    pub gpu_cpu_contention_ratio: f64,
    pub require_coalesced_pointer: bool,
    pub max_audit_burst_ms: u32,
    pub max_worker_drift_ms: u32,
    pub max_worker_gap_ms: u32,
    pub obfuscate_stage1: bool,
    pub server_side_judge_only: bool,
    pub window_ms: u64,
    pub ban_memory_ms: u64,
    pub ua_lockout_threshold: u32,
    pub ip_hard_threshold: u32,
    pub max_trials_per_window: u32,
    pub subnet_hard_threshold: u32,
    pub lockout_schedule_ms: Vec<u64>,
    pub penalize_banned_hits: bool,
    pub ban_hit_extend_ms: u64,
    pub tarpit_ms: u64,
    pub abandoned_script_threshold: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdvisoryBudget {
    pub max_advisories_per_ua: u32,
    pub max_advisories_per_ip: u32,
    pub tightened_max_advisories_per_ip: u32,
    pub advisory_window_ms: u64,
    pub persisted_across_restarts: bool,
    pub pow_step_up_rule: &'static str,
}

pub fn normalize_mode(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" => Ok("off"),
        "monitor" | "observe" => Ok("monitor"),
        "balanced" => Ok("balanced"),
        "strict" => Ok("strict"),
        "paranoid" => Ok("paranoid"),
        _ => Err(
            "invalid mode (expected: off | monitor | observe | balanced | strict | paranoid)"
                .into(),
        ),
    }
}

pub fn resolve_preset(
    raw_mode: &str,
    allow_devtools_ov: Option<bool>,
    block_cdp_ov: Option<bool>,
    block_ce_ov: Option<bool>,
    pow_bits_ov: Option<u8>,
) -> Result<ProxySnarePreset, String> {
    let mode = normalize_mode(raw_mode)?;
    let (
        threshold,
        freshness_ms,
        base_pow,
        bind_ip,
        block_ai_crawlers,
        base_ce,
        base_allow_dt,
        require_user_gesture_on_mutate,
        require_signed_context,
        require_guard_integrity,
        ecdsa_handshake_auth,
        sri,
    ) = match mode {
        "off" => (
            6, 15_000, 0, false, false, false, true, false, false, false, false, false,
        ),
        "monitor" => (
            6, 15_000, 0, false, true, false, true, false, false, false, true, true,
        ),
        "balanced" => (
            6, 15_000, 10, false, true, false, true, false, false, false, true, true,
        ),
        "strict" => (
            4, 8_000, 12, true, true, true, false, false, false, true, true, true,
        ),
        "paranoid" => (
            4, 5_000, 14, true, true, true, false, true, true, true, true, true,
        ),
        _ => unreachable!(),
    };

    let allow_devtools = match allow_devtools_ov {
        Some(v) => v,
        None => {
            if block_cdp_ov == Some(true) {
                false
            } else {
                base_allow_dt
            }
        }
    };
    let block_cdp_active = match block_cdp_ov {
        Some(v) => v,
        None => !(allow_devtools || mode == "off" || mode == "monitor"),
    };
    let block_console_eval = match block_ce_ov {
        Some(v) => v,
        None => {
            if allow_devtools {
                false
            } else {
                base_ce
            }
        }
    };
    let handshake_pow_bits = match pow_bits_ov {
        Some(b) if b <= 22 => b,
        Some(_) => return Err("pow_bits must be between 0 and 22".into()),
        None => base_pow,
    };

    Ok(ProxySnarePreset {
        mode,
        threshold,
        freshness_ms,
        handshake_pow_bits,
        bind_ip,
        block_ai_crawlers,
        block_console_eval,
        block_cdp_active,
        allow_devtools,
        require_user_gesture_on_mutate,
        require_signed_context,
        require_guard_integrity,
        ecdsa_handshake_auth,
        sri,
        user_gesture_window_ms: 15_000,
    })
}

pub fn resolve_hardness_strict(raw: &str) -> Result<Option<ProxySnareHardness>, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "none" => Ok(None),
        "relaxed" => Ok(Some(ProxySnareHardness {
            level: "relaxed",
            pow_bits: 12,
            pow_step_bits: 1,
            max_pow_bits: 16,
            require_human_kinematics: false,
            block_software_webgl: false,
            require_gpu_timing: false,
            gpu_timing_max_ms: 220,
            gpu_cpu_contention_ratio: 0.72,
            require_coalesced_pointer: false,
            max_audit_burst_ms: 4_000,
            max_worker_drift_ms: 1_500,
            max_worker_gap_ms: 1_500,
            obfuscate_stage1: true,
            server_side_judge_only: true,
            window_ms: 10 * 60_000,
            ban_memory_ms: 60 * 60_000,
            ua_lockout_threshold: 4,
            ip_hard_threshold: 3,
            max_trials_per_window: 16,
            subnet_hard_threshold: 0,
            lockout_schedule_ms: vec![30_000, 120_000, 600_000],
            penalize_banned_hits: false,
            ban_hit_extend_ms: 0,
            tarpit_ms: 0,
            abandoned_script_threshold: 8,
        })),
        "standard" => Ok(Some(ProxySnareHardness {
            level: "standard",
            pow_bits: 14,
            pow_step_bits: 2,
            max_pow_bits: 18,
            require_human_kinematics: true,
            block_software_webgl: true,
            require_gpu_timing: false,
            gpu_timing_max_ms: 180,
            gpu_cpu_contention_ratio: 0.80,
            require_coalesced_pointer: false,
            max_audit_burst_ms: 2_000,
            max_worker_drift_ms: 650,
            max_worker_gap_ms: 700,
            obfuscate_stage1: true,
            server_side_judge_only: true,
            window_ms: 30 * 60_000,
            ban_memory_ms: 12 * 3_600_000,
            ua_lockout_threshold: 2,
            ip_hard_threshold: 2,
            max_trials_per_window: 10,
            subnet_hard_threshold: 0,
            lockout_schedule_ms: vec![120_000, 900_000, 3_600_000, 21_600_000],
            penalize_banned_hits: false,
            ban_hit_extend_ms: 0,
            tarpit_ms: 0,
            abandoned_script_threshold: 5,
        })),
        "strict" => Ok(Some(ProxySnareHardness {
            level: "strict",
            pow_bits: 15,
            pow_step_bits: 2,
            max_pow_bits: 20,
            require_human_kinematics: true,
            block_software_webgl: true,
            require_gpu_timing: true,
            gpu_timing_max_ms: 150,
            gpu_cpu_contention_ratio: 0.84,
            require_coalesced_pointer: false,
            max_audit_burst_ms: 1_400,
            max_worker_drift_ms: 500,
            max_worker_gap_ms: 600,
            obfuscate_stage1: true,
            server_side_judge_only: true,
            window_ms: 60 * 60_000,
            ban_memory_ms: 48 * 3_600_000,
            ua_lockout_threshold: 2,
            ip_hard_threshold: 1,
            max_trials_per_window: 6,
            subnet_hard_threshold: 4,
            lockout_schedule_ms: vec![600_000, 3_600_000, 21_600_000, 86_400_000],
            penalize_banned_hits: true,
            ban_hit_extend_ms: 60_000,
            tarpit_ms: 0,
            abandoned_script_threshold: 4,
        })),
        "hardened" => Ok(Some(ProxySnareHardness {
            level: "hardened",
            pow_bits: 16,
            pow_step_bits: 2,
            max_pow_bits: 20,
            require_human_kinematics: true,
            block_software_webgl: true,
            require_gpu_timing: true,
            gpu_timing_max_ms: 135,
            gpu_cpu_contention_ratio: 0.86,
            require_coalesced_pointer: false,
            max_audit_burst_ms: 1_100,
            max_worker_drift_ms: 500,
            max_worker_gap_ms: 550,
            obfuscate_stage1: true,
            server_side_judge_only: true,
            window_ms: 4 * 3_600_000,
            ban_memory_ms: 7 * 86_400_000,
            // Note: ProxySnare hardened uaLockoutThreshold is 2 (vs 1 in VeilBreak).
            ua_lockout_threshold: 2,
            ip_hard_threshold: 1,
            max_trials_per_window: 4,
            subnet_hard_threshold: 3,
            lockout_schedule_ms: vec![900_000, 7_200_000, 86_400_000, 604_800_000],
            penalize_banned_hits: true,
            ban_hit_extend_ms: 120_000,
            tarpit_ms: 0,
            abandoned_script_threshold: 3,
        })),
        "fortress" => Ok(Some(ProxySnareHardness {
            level: "fortress",
            pow_bits: 18,
            pow_step_bits: 2,
            max_pow_bits: 22,
            require_human_kinematics: true,
            block_software_webgl: true,
            require_gpu_timing: true,
            gpu_timing_max_ms: 95,
            gpu_cpu_contention_ratio: 0.89,
            require_coalesced_pointer: true,
            max_audit_burst_ms: 550,
            max_worker_drift_ms: 140,
            max_worker_gap_ms: 160,
            obfuscate_stage1: true,
            server_side_judge_only: true,
            window_ms: 24 * 3_600_000,
            ban_memory_ms: 30 * 86_400_000,
            ua_lockout_threshold: 1,
            ip_hard_threshold: 1,
            max_trials_per_window: 3,
            subnet_hard_threshold: 2,
            lockout_schedule_ms: vec![3_600_000, 86_400_000, 604_800_000, 2_592_000_000],
            penalize_banned_hits: true,
            ban_hit_extend_ms: 300_000,
            tarpit_ms: 650,
            abandoned_script_threshold: 2,
        })),
        _ => Err(
            "invalid hardness (expected: none | relaxed | standard | strict | hardened | fortress)"
                .into(),
        ),
    }
}

pub fn advisory_budget_for(hardness: Option<&ProxySnareHardness>) -> AdvisoryBudget {
    match hardness {
        Some(h) if h.level == "fortress" => AdvisoryBudget {
            max_advisories_per_ua: 0,
            max_advisories_per_ip: 0,
            tightened_max_advisories_per_ip: 0,
            advisory_window_ms: h.window_ms.min(900_000),
            persisted_across_restarts: false,
            pow_step_up_rule: "fortress promotes every Tier-2 signal immediately to Tier-1 hard block (0 advisory budget)",
        },
        Some(h) => AdvisoryBudget {
            max_advisories_per_ua: 2,
            max_advisories_per_ip: 6,
            tightened_max_advisories_per_ip: 2,
            advisory_window_ms: h.window_ms.min(900_000),
            persisted_across_restarts: false,
            pow_step_up_rule: "effLevel = max(uaStrikes, uaTier, ipTier) + (uaAdvisories > 0 || ipAdvisories >= 2 ? 1 : 0); extraPowBits = effLevel * powStepBits",
        },
        None => AdvisoryBudget {
            max_advisories_per_ua: 2,
            max_advisories_per_ip: 6,
            tightened_max_advisories_per_ip: 2,
            advisory_window_ms: 600_000,
            persisted_across_restarts: false,
            pow_step_up_rule: "effLevel = max(uaStrikes, uaTier, ipTier) + (uaAdvisories > 0 || ipAdvisories >= 2 ? 1 : 0); extraPowBits = effLevel * powStepBits",
        },
    }
}

pub struct PlanDeployInput {
    pub mode: String,
    pub hardness: String,
    pub target: String,
    pub host: String,
    pub port: u16,
    pub base_path: String,
    pub paths: Vec<String>,
    pub trust_proxy: Vec<String>,
    pub ban_file: Option<String>,
    pub pow_bits: Option<u8>,
    pub allow_devtools: Option<bool>,
    pub stealth: bool,
    pub unified: bool,
}

#[derive(Debug, Serialize)]
pub struct PlanDeployOutput {
    pub ok: bool,
    pub preset: ProxySnarePreset,
    pub hardness: Option<ProxySnareHardness>,
    pub advisory_budget: AdvisoryBudget,
    pub cli_command: String,
    pub express_snippet: String,
    pub html_snippet: String,
    pub warnings: Vec<String>,
}

fn validate_cidr_or_ip(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s == "*" || s == "0.0.0.0/0" || s == "::/0" {
        return Err(
            "wildcard trust_proxy ('*', '0.0.0.0/0', '::/0') is forbidden; pass explicit IP/CIDR allowlists".into(),
        );
    }
    if let Some((ip_part, prefix_part)) = s.split_once('/') {
        let ip: IpAddr = ip_part
            .parse()
            .map_err(|_| "invalid IP address in trust_proxy entry".to_string())?;
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| "invalid CIDR prefix in trust_proxy entry".to_string())?;
        let max_bits = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix == 0 || prefix > max_bits {
            return Err("invalid CIDR prefix length in trust_proxy entry".into());
        }
        Ok(format!("{ip}/{prefix}"))
    } else {
        let ip: IpAddr = s
            .parse()
            .map_err(|_| "invalid IP address in trust_proxy entry".to_string())?;
        Ok(ip.to_string())
    }
}

pub fn build_plan_deploy(input: PlanDeployInput) -> Result<PlanDeployOutput, String> {
    if input.port == 0 {
        return Err("port must be between 1 and 65535".into());
    }
    let preset = resolve_preset(
        &input.mode,
        input.allow_devtools,
        None,
        None,
        input.pow_bits,
    )?;
    let hardness = resolve_hardness_strict(&input.hardness)?;
    let advisory_budget = advisory_budget_for(hardness.as_ref());
    let target = validate_target_url(&input.target)?;
    let base_path = validate_base_path(&input.base_path)?;

    let host_ip: IpAddr = input.host.trim().parse().map_err(|_| {
        "host must be a valid IPv4 or IPv6 bind address (e.g. 127.0.0.1)".to_string()
    })?;
    let host_str = host_ip.to_string();

    let raw_paths = if input.paths.is_empty() {
        vec!["/api".to_string()]
    } else {
        input.paths
    };
    if raw_paths.len() > 64 {
        return Err("paths exceeds maximum of 64 entries".into());
    }
    let mut clean_paths = Vec::with_capacity(raw_paths.len());
    for p in &raw_paths {
        clean_paths.push(validate_protected_path(p)?);
    }

    if input.trust_proxy.len() > 32 {
        return Err("trust_proxy exceeds maximum of 32 entries".into());
    }
    let mut clean_trust = Vec::with_capacity(input.trust_proxy.len());
    for tp in &input.trust_proxy {
        clean_trust.push(validate_cidr_or_ip(tp)?);
    }

    let clean_ban_file = match input.ban_file.as_deref() {
        Some(bf) => Some(validate_ban_file_arg(bf)?),
        None => None,
    };

    let mut warnings = Vec::new();
    if host_ip.is_unspecified() {
        warnings.push(
            "Binding to 0.0.0.0 / :: exposes ProxySnare on all interfaces; prefer 127.0.0.1 behind a reverse proxy.".into(),
        );
    }
    if preset.mode == "off" {
        warnings.push("mode='off' disables Repeater protection; use only in local tests.".into());
    } else if preset.mode == "monitor" {
        warnings.push("mode='monitor' scores requests without blocking; switch to 'balanced' or 'strict' for production enforcement.".into());
    }
    if preset.bind_ip {
        warnings.push(
            "mode='strict'/'paranoid' binds sessions to client IP (bindIp=true); for mobile roaming or corporate NAT, consider mode='balanced'.".into(),
        );
    }
    if input.unified {
        warnings.push(
            "Unified single-bundle mode requires the peer `veilbreak` package (`npm i veilbreak`); the standalone `proxysnare protect` CLI does not combine VeilBreak, so use `createUnifiedShield` / `createUnifiedMiddleware` in Node.js (see express_snippet).".into(),
        );
    }
    if base_path != "/__proxysnare" {
        warnings.push(
            "Custom `basePath` is configured via `createProxySnareServer` / `createProxySnareMiddleware` (see express_snippet); `proxysnare protect` CLI always mounts at `/__proxysnare`.".into(),
        );
    }
    if input.allow_devtools.is_some() {
        warnings.push(
            "`allowDevTools` overrides are configured via the Node.js API (see express_snippet); `proxysnare protect` CLI inherits the mode preset default.".into(),
        );
    }

    warnings.push(
        "Provision a stable >=32-byte PROXYSNARE_SECRET (e.g. `openssl rand -hex 32`) via your secret manager or systemd EnvironmentFile rather than regenerating per launch, so sessions survive restarts and multi-worker instances stay synchronized.".into(),
    );

    let mut cli = String::from(
        "PROXYSNARE_SECRET=\"${PROXYSNARE_SECRET:?Set stable >=32-byte secret (e.g. openssl rand -hex 32)}\" proxysnare protect --target ",
    );
    cli.push_str(&shell_quote_strict(&target).map_err(str::to_string)?);
    cli.push_str(&format!(
        " --host {host_str} --port {} --mode {}",
        input.port, preset.mode
    ));
    if let Some(ref h) = hardness {
        cli.push_str(&format!(" --trial-rate-limit --hardness {}", h.level));
    }
    cli.push_str(" --paths ");
    cli.push_str(&shell_quote_strict(&clean_paths.join(",")).map_err(str::to_string)?);
    if !clean_trust.is_empty() {
        cli.push_str(" --trust-proxy ");
        cli.push_str(&shell_quote_strict(&clean_trust.join(",")).map_err(str::to_string)?);
    }
    if let Some(ref bf_clean) = clean_ban_file {
        cli.push_str(" --ban-file ");
        cli.push_str(&shell_quote_strict(bf_clean).map_err(str::to_string)?);
    }
    if input.pow_bits.is_some() {
        cli.push_str(&format!(" --pow-bits {}", preset.handshake_pow_bits));
    }
    if input.stealth {
        cli.push_str(" --stealth");
    }
    cli.push_str(" --no-debug-headers");

    let paths_js = serde_json::to_string(&clean_paths).unwrap_or_else(|_| r#"["/api"]"#.into());
    let trust_line = if clean_trust.is_empty() {
        String::new()
    } else {
        let trust_js = serde_json::to_string(&clean_trust).unwrap_or_else(|_| "[]".into());
        format!("  trustProxy: {trust_js},\n")
    };
    let base_path_js =
        serde_json::to_string(&base_path).unwrap_or_else(|_| r#""/__proxysnare""#.into());
    let mut extra_js = String::new();
    if input.pow_bits.is_some() {
        extra_js.push_str(&format!(
            "  handshakePowBits: {},\n",
            preset.handshake_pow_bits
        ));
    }
    if let Some(ad) = input.allow_devtools {
        extra_js.push_str(&format!("  allowDevTools: {ad},\n"));
    }
    match (&hardness, &clean_ban_file) {
        (Some(h), Some(bf)) => {
            let bf_js = serde_json::to_string(bf).unwrap_or_else(|_| r#""""#.into());
            extra_js.push_str(&format!(
                "  hardness: \"{}\",\n  trialRateLimit: {{ persistPath: {bf_js} }},\n",
                h.level
            ));
        }
        (Some(h), None) => {
            extra_js.push_str(&format!(
                "  hardness: \"{}\",\n  trialRateLimit: true,\n",
                h.level
            ));
        }
        (None, Some(bf)) => {
            let bf_js = serde_json::to_string(bf).unwrap_or_else(|_| r#""""#.into());
            extra_js.push_str(&format!("  trialRateLimit: {{ persistPath: {bf_js} }},\n"));
        }
        (None, None) => {}
    }

    let mw_fn = if input.unified {
        "createUnifiedMiddleware"
    } else {
        "createProxySnareMiddleware"
    };
    let express_snippet = format!(
        "const {{ {mw_fn} }} = require(\"proxysnare\");\n\
app.use({mw_fn}({{\n\
  mode: \"{}\",\n\
  protectedPaths: {paths_js},\n\
  basePath: {base_path_js},\n\
  secret: process.env.PROXYSNARE_SECRET,\n\
{trust_line}  stealthMode: {},\n\
  exposeDebugHeaders: false,\n\
{extra_js}}}));",
        preset.mode, input.stealth
    );

    let html_snippet = if input.unified && preset.mode != "off" {
        format!(
            "<script src=\"{}/guard.js\" data-require-vb=\"true\" data-unified-bundle=\"true\"></script>",
            escape_html_attr(&base_path)
        )
    } else {
        format!(
            "<script src=\"{}/guard.js\"></script>",
            escape_html_attr(&base_path)
        )
    };

    Ok(PlanDeployOutput {
        ok: true,
        preset,
        hardness,
        advisory_budget,
        cli_command: cli,
        express_snippet,
        html_snippet,
        warnings,
    })
}

pub fn canonicalize_ip(raw: &str) -> Option<IpAddr> {
    let mut s = raw.trim();
    if let Some(stripped) = s.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
        s = stripped;
    }
    if let Some((addr, _zone)) = s.split_once('%') {
        s = addr;
    }
    let ip: IpAddr = s.parse().ok()?;
    match ip {
        IpAddr::V4(v4) => Some(IpAddr::V4(v4)),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                Some(IpAddr::V4(mapped))
            } else {
                Some(IpAddr::V6(v6))
            }
        }
    }
}

/// Matches `proxysnare/src/rate-limit.js` `parseAddressKeys` local exclusion list
/// (0/8, 10/8, 127/8, 169.254/16, 172.16/12, 192.168/16, ::, ::1, fc00::/7, fe80::/10).
/// Note: CGNAT 100.64.0.0/10 IS included in `/24` subnet derivation by live JS, while
/// `is_non_public_ip` still warns operators if CGNAT addresses appear in bans.json.
fn is_local_ip_for_subnet(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 0
                || a == 10
                || a == 127
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || (segs[0] & 0xfe00) == 0xfc00
                || (segs[0] & 0xffc0) == 0xfe80
        }
    }
}

pub fn is_non_public_ip(ip: IpAddr) -> bool {
    if is_local_ip_for_subnet(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            v4.is_multicast() || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => v6.is_multicast(),
    }
}

pub fn derive_subnet_key(ip: IpAddr) -> Option<String> {
    if is_local_ip_for_subnet(ip) {
        return None;
    }
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            Some(format!("{a}.{b}.{c}.0/24"))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            Some(format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2]))
        }
    }
}

fn canonicalize_subnet_key(raw: &str) -> Option<String> {
    let (addr_part, prefix_part) = raw.trim().split_once('/')?;
    let ip = canonicalize_ip(addr_part)?;
    if is_local_ip_for_subnet(ip) {
        return None;
    }
    let prefix: u8 = prefix_part.parse().ok()?;
    match (ip, prefix) {
        (IpAddr::V4(v4), 24) => {
            let [a, b, c, _] = v4.octets();
            Some(format!("{a}.{b}.{c}.0/24"))
        }
        (IpAddr::V6(v6), 48) => {
            let s = v6.segments();
            Some(format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2]))
        }
        _ => None,
    }
}

fn parse_json_ts_ms(val: Option<&Value>) -> Option<u64> {
    let v = val?;
    if let Some(u) = v.as_u64() {
        return Some(u);
    }
    if let Some(f) = v.as_f64() {
        if f.is_finite() && f >= 0.0 && f <= (u64::MAX as f64) {
            return Some(f.trunc() as u64);
        }
    }
    None
}

fn parse_json_u32_clamped(val: Option<&Value>) -> u32 {
    parse_json_ts_ms(val)
        .map(|v| u32::try_from(v).unwrap_or(u32::MAX))
        .unwrap_or(0)
}

pub fn mask_ip_for_llm(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.x")
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
    }
}

#[derive(Debug, Serialize)]
pub struct TierCount {
    pub tier: u32,
    pub count: usize,
}

#[derive(Debug, Serialize)]
pub struct BanEntryView {
    pub ip: String,
    pub subnet: Option<String>,
    pub tier: u32,
    pub hits: u32,
    pub untrusted_reason: String,
    pub remaining_ms: u64,
}

#[derive(Debug, Serialize)]
pub struct SubnetBanView {
    pub subnet: String,
    pub tier: u32,
    pub untrusted_reason: String,
    pub remaining_ms: u64,
}

#[derive(Debug, Serialize)]
pub struct IpLookupView {
    pub ip: String,
    pub subnet: Option<String>,
    pub ip_banned: bool,
    pub subnet_banned: bool,
    pub tier: u32,
    pub hard_strikes: u32,
    pub trials: u32,
    pub remaining_ms: u64,
    pub untrusted_ip_reason: Option<String>,
    pub untrusted_subnet_reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct InspectBansOutput {
    pub ok: bool,
    pub file: String,
    pub schema_version: Option<u64>,
    pub saved_at_ms: Option<u64>,
    pub bytes: u64,
    pub mode_octal: Option<String>,
    pub perms_ok_0600: Option<bool>,
    pub ips_masked: bool,
    pub persisted_advisories_supported: bool,
    pub active_ip_bans: usize,
    pub expired_ip_bans: usize,
    pub active_subnet_bans: usize,
    pub expired_subnet_bans: usize,
    pub tracked_ip_states: usize,
    pub tracked_subnet_offenders: usize,
    pub malformed_entries: usize,
    pub tier_histogram: Vec<TierCount>,
    pub top_ip_bans: Vec<BanEntryView>,
    pub top_subnet_bans: Vec<SubnetBanView>,
    pub ip_lookup: Option<IpLookupView>,
    pub warnings: Vec<String>,
}

fn extract_entries<'a>(val: Option<&'a Value>, malformed: &mut usize) -> Vec<(&'a str, &'a Value)> {
    let mut out = Vec::new();
    match val {
        Some(Value::Array(arr)) => {
            for item in arr {
                if let Some(pair) = item.as_array() {
                    if pair.len() == 2 {
                        if let Some(k) = pair[0].as_str() {
                            out.push((k, &pair[1]));
                            continue;
                        }
                    }
                }
                *malformed += 1;
            }
        }
        Some(Value::Object(map)) => {
            for (k, v) in map {
                out.push((k.as_str(), v));
            }
        }
        Some(Value::Null) | None => {}
        Some(_) => {
            *malformed += 1;
        }
    }
    out
}

fn push_bounded_warning(warnings: &mut Vec<String>, msg: String) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(msg);
    }
}

pub struct InspectBansOptions<'a> {
    pub display_label: &'a str,
    pub filter_ip: Option<&'a str>,
    pub include_raw_ips: bool,
    pub limit: usize,
    pub now_ms: Option<u64>,
}

pub fn inspect_bans_file(
    jail: &WorkspaceJail,
    path: &Path,
    opts: InspectBansOptions<'_>,
    cancel: &AtomicBool,
) -> Result<InspectBansOutput, String> {
    let InspectBansOptions {
        display_label,
        filter_ip,
        include_raw_ips,
        limit,
        now_ms,
    } = opts;
    if cancel.load(Ordering::Acquire) {
        return Err("inspection cancelled".into());
    }
    let (bytes, meta) = jail.read_regular_file_confined(path, MAX_BAN_FILE_BYTES)?;
    let now = now_ms.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    });

    let mut warnings = Vec::new();
    #[cfg(unix)]
    let (mode_octal, perms_ok_0600) = {
        let mode = meta.permissions().mode() & 0o777;
        let ok = (mode & 0o077) == 0;
        if !ok {
            push_bounded_warning(
                &mut warnings,
                format!(
                    "Ban file mode is {:04o}; tighten to 0600 so local users cannot inspect or tamper with ban state.",
                    mode
                ),
            );
        }
        (Some(format!("{mode:04o}")), Some(ok))
    };
    #[cfg(not(unix))]
    let (mode_octal, perms_ok_0600): (Option<String>, Option<bool>) = (None, None);

    let root: Value = serde_json::from_slice(&bytes)
        .map_err(|_| "ban file is not valid JSON (raw contents suppressed)".to_string())?;
    drop(bytes);

    let Some(obj) = root.as_object() else {
        return Err("ban file root must be a JSON object".into());
    };
    let schema_version = obj.get("v").and_then(Value::as_u64);
    if schema_version != Some(2) {
        push_bounded_warning(
            &mut warnings,
            format!(
                "Unexpected schema version {:?} (ProxySnare expects v: 2).",
                schema_version
            ),
        );
    }
    let saved_at_ms = parse_json_ts_ms(obj.get("savedAt"));

    let filter_canon = match filter_ip {
        Some(raw) => Some(
            canonicalize_ip(raw)
                .ok_or_else(|| "filter_ip is not a valid IPv4 or IPv6 address".to_string())?,
        ),
        None => None,
    };

    let mut malformed_entries = 0usize;
    let mut non_public_ban_count = 0usize;
    let filter_subnet = filter_canon.and_then(derive_subnet_key);

    struct DedupIpBan {
        exp: u64,
        tier: u32,
        hits: u32,
        reason: String,
    }
    let mut dedup_ip_bans: BTreeMap<IpAddr, DedupIpBan> = BTreeMap::new();
    let ip_bans = extract_entries(obj.get("ipBans"), &mut malformed_entries);
    if ip_bans.len() > MAX_BAN_ENTRIES_WARN {
        push_bounded_warning(
            &mut warnings,
            format!(
                "ipBans contains {} entries (above 20,000 cap).",
                ip_bans.len()
            ),
        );
    }
    for (raw_ip, entry) in ip_bans {
        if cancel.load(Ordering::Acquire) {
            return Err("inspection cancelled".into());
        }
        let Some(ip) = canonicalize_ip(raw_ip) else {
            malformed_entries += 1;
            continue;
        };
        let Some(eobj) = entry.as_object() else {
            malformed_entries += 1;
            continue;
        };
        let Some(exp) = parse_json_ts_ms(eobj.get("exp").or_else(|| eobj.get("until"))) else {
            malformed_entries += 1;
            continue;
        };
        let tier = parse_json_u32_clamped(eobj.get("tier"));
        let hits = parse_json_u32_clamped(eobj.get("hits"));
        let reason = sanitize_untrusted_text(
            eobj.get("reason").and_then(Value::as_str).unwrap_or(""),
            120,
        );
        dedup_ip_bans
            .entry(ip)
            .and_modify(|prev| {
                if exp >= prev.exp {
                    prev.exp = exp;
                    prev.reason = reason.clone();
                }
                prev.tier = prev.tier.max(tier);
                prev.hits = prev.hits.max(hits);
            })
            .or_insert(DedupIpBan {
                exp,
                tier,
                hits,
                reason,
            });
    }

    let cap = limit.clamp(1, 100);
    let mut active_ip_bans = 0usize;
    let mut expired_ip_bans = 0usize;
    let mut tier_hist: BTreeMap<u32, usize> = BTreeMap::new();
    let mut all_active_ips: Vec<BanEntryView> = Vec::with_capacity(cap.min(64));
    let mut lookup_ip_banned = false;
    let mut lookup_ip_tier = 0u32;
    let mut lookup_ip_rem = 0u64;
    let mut lookup_ip_reason: Option<String> = None;

    for (ip, rec) in dedup_ip_bans {
        if rec.exp > now {
            if is_non_public_ip(ip) {
                non_public_ban_count += 1;
            }
            active_ip_bans += 1;
            let rem = rec.exp.saturating_sub(now);
            if tier_hist.len() < MAX_TIER_HISTOGRAM || tier_hist.contains_key(&rec.tier) {
                *tier_hist.entry(rec.tier).or_insert(0) += 1;
            }
            if filter_canon == Some(ip) {
                lookup_ip_banned = true;
                lookup_ip_tier = rec.tier;
                lookup_ip_rem = rem;
                if !rec.reason.is_empty() {
                    lookup_ip_reason = Some(rec.reason.clone());
                }
            }
            all_active_ips.push(BanEntryView {
                ip: if include_raw_ips {
                    ip.to_string()
                } else {
                    mask_ip_for_llm(ip)
                },
                subnet: derive_subnet_key(ip),
                tier: rec.tier,
                hits: rec.hits,
                untrusted_reason: rec.reason,
                remaining_ms: rem,
            });
            if all_active_ips.len() > cap * 4 {
                all_active_ips.sort_by(|a, b| {
                    b.tier
                        .cmp(&a.tier)
                        .then_with(|| b.remaining_ms.cmp(&a.remaining_ms))
                        .then_with(|| a.ip.cmp(&b.ip))
                });
                all_active_ips.truncate(cap);
            }
        } else {
            expired_ip_bans += 1;
        }
    }

    struct DedupIpState {
        hard_strikes: u32,
        trials: u32,
        tier: u32,
    }
    let mut dedup_ip_states: BTreeMap<IpAddr, DedupIpState> = BTreeMap::new();
    let ip_states = extract_entries(obj.get("ipState"), &mut malformed_entries);
    for (raw_ip, st) in ip_states {
        if cancel.load(Ordering::Acquire) {
            return Err("inspection cancelled".into());
        }
        let Some(ip) = canonicalize_ip(raw_ip) else {
            malformed_entries += 1;
            continue;
        };
        let Some(sobj) = st.as_object() else {
            malformed_entries += 1;
            continue;
        };
        if let Some(state_exp) = parse_json_ts_ms(sobj.get("exp").or_else(|| sobj.get("memExp"))) {
            if state_exp <= now {
                continue;
            }
        }
        let trial_expired = parse_json_ts_ms(sobj.get("trialExp")).is_some_and(|te| te <= now);
        let hard_strikes = if trial_expired {
            0
        } else {
            parse_json_u32_clamped(sobj.get("hardStrikes"))
        };
        let trials = if trial_expired {
            0
        } else {
            parse_json_u32_clamped(sobj.get("trials"))
        };
        let tier = parse_json_u32_clamped(sobj.get("tier"));
        dedup_ip_states
            .entry(ip)
            .and_modify(|prev| {
                prev.hard_strikes = prev.hard_strikes.max(hard_strikes);
                prev.trials = prev.trials.max(trials);
                prev.tier = prev.tier.max(tier);
            })
            .or_insert(DedupIpState {
                hard_strikes,
                trials,
                tier,
            });
    }
    let tracked_ip_states = dedup_ip_states.len();
    let mut lookup_hard_strikes = 0u32;
    let mut lookup_trials = 0u32;
    if let Some(target_ip) = filter_canon {
        if let Some(st) = dedup_ip_states.get(&target_ip) {
            lookup_hard_strikes = st.hard_strikes;
            lookup_trials = st.trials;
            if lookup_ip_tier == 0 {
                lookup_ip_tier = st.tier;
            }
        }
    }

    struct DedupSubnetBan {
        exp: u64,
        tier: u32,
        reason: String,
    }
    let mut dedup_sub_bans: BTreeMap<String, DedupSubnetBan> = BTreeMap::new();
    let sub_bans = extract_entries(obj.get("subnetBans"), &mut malformed_entries);
    for (raw_sub, entry) in sub_bans {
        if cancel.load(Ordering::Acquire) {
            return Err("inspection cancelled".into());
        }
        let Some(sub) = canonicalize_subnet_key(raw_sub) else {
            malformed_entries += 1;
            continue;
        };
        let Some(eobj) = entry.as_object() else {
            malformed_entries += 1;
            continue;
        };
        let Some(exp) = parse_json_ts_ms(eobj.get("exp").or_else(|| eobj.get("until"))) else {
            malformed_entries += 1;
            continue;
        };
        let tier = parse_json_u32_clamped(eobj.get("tier"));
        let reason = sanitize_untrusted_text(
            eobj.get("reason").and_then(Value::as_str).unwrap_or(""),
            120,
        );
        dedup_sub_bans
            .entry(sub)
            .and_modify(|prev| {
                if exp >= prev.exp {
                    prev.exp = exp;
                    prev.reason = reason.clone();
                }
                prev.tier = prev.tier.max(tier);
            })
            .or_insert(DedupSubnetBan { exp, tier, reason });
    }

    let mut active_subnet_bans = 0usize;
    let mut expired_subnet_bans = 0usize;
    let mut all_active_subnets: Vec<SubnetBanView> = Vec::with_capacity(cap.min(64));
    let mut lookup_subnet_banned = false;
    let mut lookup_subnet_reason: Option<String> = None;

    for (sub, rec) in dedup_sub_bans {
        if rec.exp > now {
            active_subnet_bans += 1;
            let rem = rec.exp.saturating_sub(now);
            if filter_subnet.as_deref() == Some(sub.as_str()) {
                lookup_subnet_banned = true;
                lookup_ip_tier = lookup_ip_tier.max(rec.tier);
                lookup_ip_rem = lookup_ip_rem.max(rem);
                if !rec.reason.is_empty() {
                    lookup_subnet_reason = Some(rec.reason.clone());
                }
            }
            all_active_subnets.push(SubnetBanView {
                subnet: sub,
                tier: rec.tier,
                untrusted_reason: rec.reason,
                remaining_ms: rem,
            });
            if all_active_subnets.len() > cap * 4 {
                all_active_subnets.sort_by(|a, b| {
                    b.tier
                        .cmp(&a.tier)
                        .then_with(|| b.remaining_ms.cmp(&a.remaining_ms))
                        .then_with(|| a.subnet.cmp(&b.subnet))
                });
                all_active_subnets.truncate(cap);
            }
        } else {
            expired_subnet_bans += 1;
        }
    }

    let sub_off = extract_entries(obj.get("subnetOffenders"), &mut malformed_entries);
    let mut dedup_sub_offenders: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();
    for (raw_sub, v) in sub_off {
        if cancel.load(Ordering::Acquire) {
            return Err("inspection cancelled".into());
        }
        let Some(sub) = canonicalize_subnet_key(raw_sub) else {
            malformed_entries += 1;
            continue;
        };
        let Some(sobj) = v.as_object() else {
            malformed_entries += 1;
            continue;
        };
        if let Some(exp) = parse_json_ts_ms(sobj.get("exp").or_else(|| sobj.get("until"))) {
            if exp <= now {
                continue;
            }
        }
        let Some(arr) = sobj.get("ips").and_then(Value::as_array) else {
            malformed_entries += 1;
            continue;
        };
        let entry = dedup_sub_offenders.entry(sub).or_default();
        for item in arr {
            if let Some(ip) = item.as_str().and_then(canonicalize_ip) {
                if entry.len() <= MAX_SUBNET_IPS {
                    entry.insert(ip);
                }
            } else {
                malformed_entries += 1;
            }
        }
    }
    drop(root);

    let tracked_subnet_offenders = dedup_sub_offenders.len();
    for (sub, ips) in &dedup_sub_offenders {
        if ips.len() > MAX_SUBNET_IPS {
            push_bounded_warning(
                &mut warnings,
                format!(
                    "Subnet '{}' exceeds MAX_SUBNET_IPS ({MAX_SUBNET_IPS}).",
                    sanitize_untrusted_text(sub, 64)
                ),
            );
        }
    }

    if non_public_ban_count > 0 {
        push_bounded_warning(
            &mut warnings,
            format!(
                "Found {non_public_ban_count} private/loopback/CGNAT IP ban(s); verify --trust-proxy CIDRs so reverse-proxy IPs are not being banned."
            ),
        );
    }

    all_active_ips.sort_by(|a, b| {
        b.tier
            .cmp(&a.tier)
            .then_with(|| b.remaining_ms.cmp(&a.remaining_ms))
            .then_with(|| a.ip.cmp(&b.ip))
    });
    all_active_subnets.sort_by(|a, b| {
        b.tier
            .cmp(&a.tier)
            .then_with(|| b.remaining_ms.cmp(&a.remaining_ms))
            .then_with(|| a.subnet.cmp(&b.subnet))
    });

    all_active_ips.truncate(cap);
    all_active_subnets.truncate(cap);

    let ip_lookup = filter_canon.map(|ip| IpLookupView {
        ip: if include_raw_ips {
            ip.to_string()
        } else {
            mask_ip_for_llm(ip)
        },
        subnet: filter_subnet,
        ip_banned: lookup_ip_banned,
        subnet_banned: lookup_subnet_banned,
        tier: lookup_ip_tier,
        hard_strikes: lookup_hard_strikes,
        trials: lookup_trials,
        remaining_ms: lookup_ip_rem,
        untrusted_ip_reason: lookup_ip_reason,
        untrusted_subnet_reason: lookup_subnet_reason,
    });

    Ok(InspectBansOutput {
        ok: true,
        file: sanitize_untrusted_text(display_label, 128),
        schema_version,
        saved_at_ms,
        bytes: meta.len(),
        mode_octal,
        perms_ok_0600,
        ips_masked: !include_raw_ips,
        // ProxySnare rate-limit.js v2 persists ipBans/ipState/subnetBans/subnetOffenders only;
        // sliding advisories, uaBans, and uaState are strictly in-memory.
        persisted_advisories_supported: false,
        active_ip_bans,
        expired_ip_bans,
        active_subnet_bans,
        expired_subnet_bans,
        tracked_ip_states,
        tracked_subnet_offenders,
        malformed_entries,
        tier_histogram: tier_hist
            .into_iter()
            .map(|(tier, count)| TierCount { tier, count })
            .collect(),
        top_ip_bans: all_active_ips,
        top_subnet_bans: all_active_subnets,
        ip_lookup,
        warnings,
    })
}

// =========================================================================
// 2-Tier Blind Telemetry Triage (100% parity with src/polymorphic.js & v2.4.0)
// =========================================================================

pub struct TriageTelemetryInput {
    pub hardness: String,
    pub user_agent: String,
    pub worker_user_agent: Option<String>,
    pub worker_total_ms: f64,
    pub main_total_ms: f64,
    pub date_total_ms: Option<f64>,
    pub worker_max_gap_ms: Option<f64>,
    pub missing_timing_fields: bool,
    pub webdriver: bool,
    pub cdp_active: bool,
    pub automation_global: bool,
    pub native_tampered: bool,
    pub iframe_hooked: bool,
    pub platform: Option<String>,
    pub worker_platform: Option<String>,
    pub webgl_renderer: Option<String>,
    pub worker_webgl_renderer: Option<String>,
    pub webgl_unavailable: bool,
    pub non_gl_witnesses_ok: u8,
    pub gl_ms: Option<f64>,
    pub worker_gpu_ms: Option<f64>,
    pub cpu_ratio: Option<f64>,
    pub kinematics_missing: bool,
    pub kinematics_kind: Option<String>,
    pub kinematics_trusted: Option<bool>,
    pub kinematics_touch_contact: Option<bool>,
    pub kinematics_moves: Option<u32>,
    pub kinematics_path_px: Option<f64>,
    pub kinematics_span_ms: Option<f64>,
    pub kinematics_max_dev: Option<f64>,
    pub kinematics_dt_cv: Option<f64>,
    pub kinematics_dwell_ms: Option<f64>,
    pub kinematics_coalesced: Option<i32>,
    pub kinematics_movement: Option<f64>,
    pub prior_ua_advisories: u32,
    pub prior_ip_advisories: u32,
    pub prior_ua_strikes: u32,
    pub prior_ua_tier: u32,
    pub prior_ip_tier: u32,
    pub prior_ip_hard_strikes: u32,
    pub prior_ip_trials: u32,
}

#[derive(Debug, Serialize)]
pub struct TriageTelemetryOutput {
    pub ok: bool,
    pub verdict: &'static str,
    pub hardness: &'static str,
    pub tier: u8,
    pub hard: bool,
    pub score: u32,
    pub flags: u32,
    pub reason: String,
    pub advisories: Vec<&'static str>,
    pub advisory_budget_exceeded: bool,
    pub next_pow_bits: u8,
    pub extra_pow_bits: u8,
    pub fp_notes: Vec<String>,
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_word_prefix(low: &str, needle: &str) -> bool {
    let bytes = low.as_bytes();
    for (idx, _) in low.match_indices(needle) {
        if idx == 0 || !is_word_byte(bytes[idx - 1]) {
            return true;
        }
    }
    false
}

fn contains_word_exact(low: &str, needle: &str) -> bool {
    let bytes = low.as_bytes();
    for (idx, _) in low.match_indices(needle) {
        let before_ok = idx == 0 || !is_word_byte(bytes[idx - 1]);
        let after = idx + needle.len();
        let after_ok = after >= bytes.len() || !is_word_byte(bytes[after]);
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

fn matches_rx_series(low: &str) -> bool {
    let bytes = low.as_bytes();
    for (idx, _) in low.match_indices("rx") {
        if idx > 0 && is_word_byte(bytes[idx - 1]) {
            continue;
        }
        let mut p = idx + 2;
        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        if p + 4 <= bytes.len()
            && matches!(bytes[p], b'6'..=b'9')
            && bytes[p + 1..p + 4].iter().all(u8::is_ascii_digit)
            && (p + 4 >= bytes.len() || !is_word_byte(bytes[p + 4]))
        {
            return true;
        }
    }
    false
}

fn matches_gtx_10_16_series(low: &str) -> bool {
    let bytes = low.as_bytes();
    for (idx, _) in low.match_indices("gtx") {
        if idx > 0 && is_word_byte(bytes[idx - 1]) {
            continue;
        }
        let mut p = idx + 3;
        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        if p + 4 <= bytes.len()
            && bytes[p] == b'1'
            && matches!(bytes[p + 1], b'0' | b'6')
            && bytes[p + 2].is_ascii_digit()
            && bytes[p + 3].is_ascii_digit()
            && (p + 4 >= bytes.len() || !is_word_byte(bytes[p + 4]))
        {
            return true;
        }
    }
    false
}

fn matches_apple_m(low: &str, _max_gen: u8) -> bool {
    // Parity with polymorphic.js `/Apple M\d/i` (matches "Apple M1Pro", "Apple M10", "Apple M4", etc.)
    let bytes = low.as_bytes();
    for (idx, _) in low.match_indices("apple") {
        if idx > 0 && is_word_byte(bytes[idx - 1]) {
            continue;
        }
        let mut p = idx + 5;
        let ws_start = p;
        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        if p == ws_start || p + 2 > bytes.len() || bytes[p] != b'm' {
            continue;
        }
        if bytes[p + 1].is_ascii_digit() {
            return true;
        }
    }
    false
}

fn classify_ua_os(ua: &str) -> &'static str {
    let low = ua.to_ascii_lowercase();
    if low.contains("iphone") || low.contains("ipad") || low.contains("ipod") {
        "ios"
    } else if low.contains("android") {
        "android"
    } else if low.contains("windows nt") {
        "win"
    } else if low.contains("macintosh") || low.contains("mac os x") {
        "mac"
    } else if low.contains("linux") {
        "linux"
    } else {
        "other"
    }
}

fn extract_chrome_major_dot(ua: &str) -> Option<&str> {
    let idx = ua.find("Chrome/")?;
    let rest = &ua[idx + 7..];
    let dot = rest.find('.')?;
    let maj = &rest[..dot];
    if !maj.is_empty() && maj.bytes().all(|b| b.is_ascii_digit()) {
        Some(maj)
    } else {
        None
    }
}

/// Exact parity with `proxysnare/src/polymorphic.js` `isWorkerUaCoherent`.
fn is_worker_ua_coherent(http_ua: &str, worker_ua: &str, is_mobile_iab_ua: bool) -> bool {
    let w = worker_ua.trim();
    if w.is_empty() {
        return false;
    }
    let h = http_ua.trim();
    if h.is_empty() || h == w {
        return true;
    }
    let h_os = classify_ua_os(h);
    let w_os = classify_ua_os(w);
    if h_os != "other" && w_os != "other" && h_os != w_os {
        return false;
    }
    let h_low = h.to_ascii_lowercase();
    let w_low = w.to_ascii_lowercase();
    if h_low.contains("firefox/") != w_low.contains("firefox/") {
        return false;
    }
    if h_low.contains("applewebkit/") && !w_low.contains("applewebkit/") {
        return false;
    }
    if is_mobile_iab_ua || matches!(h_os, "ios" | "android") {
        return true;
    }
    if let (Some(h_ch), Some(w_ch)) = (extract_chrome_major_dot(h), extract_chrome_major_dot(w)) {
        if h_ch == w_ch && h_os == w_os {
            return true;
        }
    }
    false
}

fn is_mobile_iab(ua: &str) -> bool {
    let low = ua.to_ascii_lowercase();
    let is_ios = low.contains("iphone") || low.contains("ipad") || low.contains("ipod");
    let is_mobile = is_ios || low.contains("android") || low.contains("mobile");
    if !is_mobile {
        return false;
    }
    let is_ios_webview = is_ios && !(low.contains("version/") && low.contains("safari/"));
    if is_ios_webview {
        return true;
    }
    if contains_word_prefix(&low, "wv)") {
        return true;
    }
    [
        "fban",
        "fbav",
        "fb_iab",
        "fbios",
        "fb4a",
        "instagram",
        "linkedinapp",
        "twitter",
        "line/",
        "micromessenger",
        "wechat",
        "bytedancewebview",
        "tiktok",
        "musical_ly",
        "snapchat",
        "telegram",
        "whatsapp",
        "pinterest",
        "reddit",
        "gsa/",
        "crios",
        "fxios",
        "edgios",
        "duckduckgo",
        "samsungbrowser",
    ]
    .iter()
    .any(|tok| low.contains(tok))
}

fn is_headless_sw_webgl(r: &str) -> bool {
    let low = r.to_ascii_lowercase();
    [
        "swiftshader",
        "subzero",
        "llvmpipe",
        "mesa offscreen",
        "software rasterizer",
    ]
    .iter()
    .any(|n| low.contains(n))
}

fn is_windows_basic_sw(r: &str) -> bool {
    r.to_ascii_lowercase()
        .contains("microsoft basic render driver")
}

fn is_desktop_hw_gpu(r: &str) -> bool {
    let low = r.to_ascii_lowercase();
    if matches_rx_series(&low) || matches_apple_m(&low, 5) {
        return true;
    }
    [
        "nvidia",
        "geforce",
        "rtx",
        "gtx",
        "radeon",
        "amd",
        "intel",
        "uhd",
        "iris",
        "mesa intel",
        "mesa amd",
    ]
    .iter()
    .any(|n| contains_word_exact(&low, n))
}

fn is_high_end_gpu(r: &str) -> bool {
    let low = r.to_ascii_lowercase();
    contains_word_exact(&low, "rtx")
        || matches_gtx_10_16_series(&low)
        || matches_rx_series(&low)
        || contains_word_exact(&low, "radeon pro")
        || matches_apple_m(&low, 5)
}

fn classify_gpu_api(r: &str) -> &'static str {
    let low = r.to_ascii_lowercase();
    if low.contains("direct3d") || low.contains("d3d11") || low.contains("d3d9") {
        "d3d"
    } else if low.contains("apple gpu") || matches_apple_m(&low, 9) || low.contains("metal") {
        "apple"
    } else if contains_word_exact(&low, "mesa") {
        "mesa"
    } else {
        ""
    }
}

fn has_gpu_os_lie(ua_os: &str, renderer: &str) -> bool {
    if renderer.is_empty() {
        return false;
    }
    let low = renderer.to_ascii_lowercase();
    match ua_os {
        "win" => {
            low.contains("intel iris opengl engine")
                || low.contains("apple gpu")
                || matches_apple_m(&low, 9)
        }
        "linux" | "mac" => {
            low.contains("direct3d11") || low.contains("d3d11") || low.contains("direct3d9")
        }
        "ios" => {
            contains_word_prefix(&low, "direct3d")
                || contains_word_exact(&low, "d3d11")
                || contains_word_exact(&low, "d3d9")
                || contains_word_exact(&low, "nvidia")
                || contains_word_exact(&low, "geforce")
                || contains_word_exact(&low, "radeon")
                || contains_word_exact(&low, "mesa")
                || contains_word_exact(&low, "intel")
        }
        "android" => {
            contains_word_prefix(&low, "direct3d")
                || contains_word_exact(&low, "d3d11")
                || contains_word_exact(&low, "d3d9")
                || low.contains("apple gpu")
                || matches_apple_m(&low, 9)
                || contains_word_exact(&low, "geforce")
                || contains_word_exact(&low, "radeon")
                || contains_word_exact(&low, "mesa intel")
                || contains_word_exact(&low, "mesa amd")
        }
        _ => false,
    }
}

fn compute_pow_for_state(
    profile: &ProxySnareHardness,
    ua_strikes: u32,
    ua_tier: u32,
    ip_tier: u32,
    ua_adv: u32,
    ip_adv: u32,
    ip_trials: u32,
) -> (u8, u8) {
    let adv_bump = if ua_adv > 0 || ip_adv >= 2 { 1 } else { 0 };
    let eff_level = ua_strikes
        .max(ua_tier)
        .max(ip_tier)
        .saturating_add(adv_bump);
    let extra = if eff_level > 0 {
        eff_level.saturating_mul(u32::from(profile.pow_step_bits))
    } else if ip_trials >= 3 {
        u32::from(profile.pow_step_bits)
    } else {
        0
    };
    let cap = profile.pow_bits.max(profile.max_pow_bits);
    let next = (u32::from(profile.pow_bits).saturating_add(extra)).min(u32::from(cap)) as u8;
    let extra_u8 = extra.min(24) as u8;
    (next, extra_u8)
}

/// Exact state-transition parity with `proxysnare/src/rate-limit.js` `recordFailureWithKeys`
/// (lines 910-1022) followed by `check()` / `computePowBits()`.
/// Returns `(next_pow_bits, extra_pow_bits, lockout_triggered)`.
fn simulate_failure_pow(
    profile: &ProxySnareHardness,
    input: &TriageTelemetryInput,
    hard: bool,
    weight: u32,
) -> (u8, u8, bool) {
    let mut next_ua_strikes = input.prior_ua_strikes.saturating_add(weight);
    let mut next_ua_tier = input.prior_ua_tier;
    let mut next_ua_adv = input.prior_ua_advisories;

    let next_ip_hard = input.prior_ip_hard_strikes.saturating_add(u32::from(hard));
    let mut next_ip_trials = input.prior_ip_trials.saturating_add(1);
    let mut next_ip_tier = input.prior_ip_tier;
    let mut next_ip_adv = input.prior_ip_advisories;
    let mut lockout_triggered = false;

    if next_ip_hard >= profile.ip_hard_threshold
        || next_ip_trials >= profile.max_trials_per_window
        || (hard && next_ip_tier > 0)
    {
        next_ip_tier = next_ip_tier.saturating_add(1).min(100);
        next_ip_trials = 0;
        next_ip_adv = 0;
        next_ua_strikes = 0;
        next_ua_adv = 0;
        lockout_triggered = true;
    } else if next_ua_strikes >= profile.ua_lockout_threshold || next_ua_tier > 0 {
        next_ua_tier = next_ua_tier.saturating_add(1).min(100);
        next_ua_strikes = 0;
        next_ua_adv = 0;
        lockout_triggered = true;
    }

    let (next_pow, extra_pow) = compute_pow_for_state(
        profile,
        next_ua_strikes,
        next_ua_tier,
        next_ip_tier,
        next_ua_adv,
        next_ip_adv,
        next_ip_trials,
    );
    (next_pow, extra_pow, lockout_triggered)
}

pub fn triage_telemetry(input: TriageTelemetryInput) -> Result<TriageTelemetryOutput, String> {
    for s in [
        Some(input.user_agent.as_str()),
        input.worker_user_agent.as_deref(),
        input.platform.as_deref(),
        input.worker_platform.as_deref(),
        input.webgl_renderer.as_deref(),
        input.worker_webgl_renderer.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if s.len() > MAX_EVAL_STRING_BYTES {
            return Err("telemetry string field exceeds 4096 byte safety limit".into());
        }
    }
    let profile = resolve_hardness_strict(&input.hardness)?.ok_or_else(|| {
        "hardness must be one of relaxed | standard | strict | hardened | fortress".to_string()
    })?;
    let is_fortress = profile.level == "fortress";
    let ua_os = classify_ua_os(&input.user_agent);
    let low_ua = input.user_agent.to_ascii_lowercase();
    let is_mobile = matches!(ua_os, "ios" | "android") || low_ua.contains("mobile");
    let is_mobile_iab_ua = is_mobile_iab(&input.user_agent);
    let is_firefox = low_ua.contains("firefox/");
    let is_chromium =
        (low_ua.contains("chrome/") || low_ua.contains("chromium/") || low_ua.contains("edg/"))
            && !is_firefox;

    let mut fp_notes: Vec<String> = Vec::new();
    let mut t2_points = 0u32;
    let mut t2_score = 0u32;
    let mut t2_flags = 0u32;
    let mut t2_reasons: Vec<&'static str> = Vec::new();

    let hard_out = |score: u32, flags: u32, reason: &'static str, mut fp_notes: Vec<String>| {
        let (next_pow, extra_pow, lockout) = simulate_failure_pow(&profile, &input, true, 2);
        if lockout {
            fp_notes.push(
                "Lockout triggered immediately; next_pow_bits reflects the post-lockout PoW difficulty after lockout expiry.".into(),
            );
        }
        Ok(TriageTelemetryOutput {
            ok: false,
            verdict: "hard_block",
            hardness: profile.level,
            tier: 1,
            hard: true,
            score,
            flags,
            reason: reason.to_string(),
            advisories: Vec::new(),
            advisory_budget_exceeded: false,
            next_pow_bits: next_pow,
            extra_pow_bits: extra_pow,
            fp_notes,
        })
    };

    // 1) Worker-vs-Main Anti-Debugger Pause Physics (exact parity with polymorphic.js:736-783)
    let strict_fields = matches!(profile.level, "strict" | "hardened" | "fortress");
    let mobile_pad = if is_mobile { 1800.0 } else { 0.0 };
    if !input.worker_total_ms.is_finite()
        || !input.main_total_ms.is_finite()
        || input.worker_total_ms < 1.0
        || input.main_total_ms < 0.0
        || input.date_total_ms.is_some_and(|dt| !dt.is_finite())
        || input
            .worker_max_gap_ms
            .is_some_and(|g| !g.is_finite() || g < 0.0)
    {
        return hard_out(20, 1, "TIMING_INVALID", fp_notes);
    }
    if strict_fields && input.missing_timing_fields {
        return hard_out(20, 1, "TIMING_FIELDS_MISSING", fp_notes);
    }
    // When operators omit optional timing fields in partial triage calls, default to coherent
    // baseline values (date_total_ms = main_total_ms, worker_max_gap_ms = 0.0) unless
    // `missing_timing_fields: true` explicitly tests stripped telemetry.
    let eff_date_total_ms = if input.missing_timing_fields {
        input.date_total_ms
    } else {
        Some(input.date_total_ms.unwrap_or(input.main_total_ms))
    };
    let eff_worker_max_gap_ms = if input.missing_timing_fields {
        input.worker_max_gap_ms
    } else {
        Some(input.worker_max_gap_ms.unwrap_or(0.0))
    };

    let burst_limit = f64::from(profile.max_audit_burst_ms) + mobile_pad;
    let drift_limit = f64::from(profile.max_worker_drift_ms) + if is_mobile { 450.0 } else { 0.0 };
    let drift = (input.worker_total_ms - input.main_total_ms).abs();
    let burst_ms = input.worker_total_ms.max(input.main_total_ms);
    let clocks_agree = eff_date_total_ms
        .is_some_and(|dt| dt.is_finite() && (dt - input.main_total_ms).abs() <= 120.0);

    if burst_ms > burst_limit {
        let mild_cap = f64::from(profile.max_audit_burst_ms) * 2.0 + mobile_pad;
        let mild = burst_ms <= mild_cap && clocks_agree && drift <= 120.0;
        if !mild || is_fortress {
            return hard_out(20, 2, "DEBUGGER_BURST_TOO_SLOW", fp_notes);
        }
        t2_points += 1;
        t2_score += 20;
        t2_flags |= 2;
        t2_reasons.push("DEBUGGER_BURST_TOO_SLOW");
    }
    if drift > drift_limit {
        let mild = burst_ms <= burst_limit && drift <= drift_limit * 2.0 && clocks_agree;
        if !mild || is_fortress {
            return hard_out(20, 4, "DEBUGGER_WORKER_DRIFT", fp_notes);
        }
        t2_points += 1;
        t2_score += 20;
        t2_flags |= 4;
        t2_reasons.push("DEBUGGER_WORKER_DRIFT");
    }
    if let Some(dt) = eff_date_total_ms {
        let skew_cap =
            f64::from(profile.max_worker_drift_ms.saturating_mul(2)).max(300.0) + mobile_pad;
        if dt.is_finite() && (input.worker_total_ms - dt).abs() > skew_cap {
            return hard_out(20, 8, "CLOCK_SKEW_TAMPER", fp_notes);
        }
    }
    if let Some(gap) = eff_worker_max_gap_ms {
        let gap_limit = f64::from(profile.max_worker_gap_ms) + mobile_pad;
        if gap > gap_limit {
            let mild_cap = f64::from(profile.max_worker_gap_ms) * 2.0 + mobile_pad;
            let mild = gap <= mild_cap && drift <= 120.0 && clocks_agree;
            if !mild || is_fortress {
                return hard_out(20, 16, "WORKER_GAP_STALL", fp_notes);
            }
            t2_points += 1;
            t2_score += 20;
            t2_flags |= 16;
            t2_reasons.push("WORKER_GAP_STALL");
        }
    }

    // 2) Deterministic Tier-1 browser integrity proofs
    if input.native_tampered {
        return hard_out(12, 1024, "NATIVE_TOSTRING_TAMPER", fp_notes);
    }
    if input.iframe_hooked {
        return hard_out(12, 1024, "IFRAME_REALM_HOOK", fp_notes);
    }
    if input.webdriver {
        return hard_out(12, 64, "WEBDRIVER_ACTIVE", fp_notes);
    }
    if input.automation_global {
        return hard_out(12, 256, "AUTOMATION_GLOBAL_PRESENT", fp_notes);
    }
    if input.cdp_active {
        return hard_out(14, 128, "CDP_ACTIVE", fp_notes);
    }
    if let Some(ref wua) = input.worker_user_agent {
        if !is_worker_ua_coherent(&input.user_agent, wua, is_mobile_iab_ua) {
            return hard_out(14, 2048, "WORKER_INTEGRITY_FAILED", fp_notes);
        }
        if is_mobile_iab_ua && wua.trim() != input.user_agent.trim() {
            fp_notes.push(
                "iOS/Android in-app browser Workers frequently strip app UA suffixes; ProxySnare allows OS-coherent Worker UAs on mobile IABs.".into(),
            );
        }
    }
    let main_pl = input.platform.as_deref().unwrap_or("");
    let worker_pl = input.worker_platform.as_deref().unwrap_or("");
    if !worker_pl.is_empty() && (main_pl.is_empty() || worker_pl != main_pl) {
        return hard_out(14, 2048, "WORKER_PLATFORM_MISMATCH", fp_notes);
    }

    // 3) OS-vs-Platform & OS-vs-GPU coherence
    let eff_pl = if !main_pl.is_empty() {
        main_pl
    } else {
        worker_pl
    };
    if strict_fields
        && matches!(ua_os, "win" | "mac" | "linux")
        && eff_pl.is_empty()
        && (input.platform.is_some() || input.worker_platform.is_some())
    {
        return hard_out(12, 512, "OS_PLATFORM_MISSING", fp_notes);
    }
    if !eff_pl.is_empty() {
        let is_iphone_or_ipod = low_ua.contains("iphone") || low_ua.contains("ipod");
        let plat_lie = (ua_os == "linux" && (eff_pl.starts_with("Win") || eff_pl == "MacIntel"))
            || (ua_os == "win" && (eff_pl.starts_with("Linux") || eff_pl == "MacIntel"))
            || (ua_os == "mac" && (eff_pl.starts_with("Win") || eff_pl.starts_with("Linux")))
            || (ua_os == "ios"
                && (eff_pl.starts_with("Win")
                    || eff_pl.starts_with("Linux")
                    || (is_iphone_or_ipod && eff_pl == "MacIntel")))
            || (ua_os == "android" && (eff_pl.starts_with("Win") || eff_pl == "MacIntel"));
        if plat_lie {
            return hard_out(12, 512, "OS_PLATFORM_LIE", fp_notes);
        }
    }
    let wr = input.webgl_renderer.as_deref().unwrap_or("");
    let wwr = input.worker_webgl_renderer.as_deref().unwrap_or("");
    if has_gpu_os_lie(ua_os, wr) || has_gpu_os_lie(ua_os, wwr) {
        return hard_out(12, 512, "GPU_OS_LIE", fp_notes);
    }

    // 4) WebGL availability, software GPU, and GPU timing + CPU contention physics
    if input.webgl_unavailable {
        if input.non_gl_witnesses_ok == 0 {
            // Exact parity with polymorphic.js:954-964: zero passing hardware witnesses triggers WITNESS_INSUFFICIENT.
            return hard_out(12, 15, "WITNESS_INSUFFICIENT", fp_notes);
        } else if is_fortress {
            return hard_out(14, 32768, "WEBGL_SHADER_WITNESS_MISSING", fp_notes);
        } else if input.non_gl_witnesses_ok >= 2 {
            if profile.block_software_webgl {
                t2_points += 1;
                t2_score += 10;
                t2_flags |= 32768;
                t2_reasons.push("WEBGL_UNAVAILABLE");
                fp_notes.push(
                    "Corporate VDI/RDP browsers without WebGL receive a Tier-2 weight-1 advisory when >=2 non-GL hardware witnesses pass (outside fortress).".into(),
                );
            }
        } else {
            // Genuine WebGL-unavailable with 1 non-GL witness is weight 2 (soft deny, never advisory pass).
            t2_points += 2;
            t2_score += 14;
            t2_flags |= 32768;
            t2_reasons.push("WEBGL_SHADER_WITNESS_MISSING");
        }
    } else if profile.block_software_webgl {
        let sw_hit = is_headless_sw_webgl(wr)
            || is_headless_sw_webgl(wwr)
            || (is_fortress && (is_windows_basic_sw(wr) || is_windows_basic_sw(wwr)));
        if sw_hit {
            return hard_out(14, 32768, "HEADLESS_SOFTWARE_WEBGL", fp_notes);
        }
        if !wwr.is_empty() && wr.is_empty() {
            return hard_out(14, 32768, "WEBGL_WORKER_RENDERER_MISMATCH", fp_notes);
        }
        if !wr.is_empty() && !wwr.is_empty() {
            let m_api = classify_gpu_api(wr);
            let w_api = classify_gpu_api(wwr);
            if !m_api.is_empty() && !w_api.is_empty() && m_api != w_api {
                return hard_out(14, 32768, "WEBGL_WORKER_RENDERER_MISMATCH", fp_notes);
            }
        }

        // WEBGL_TIMING_TAMPER runs BEFORE `!is_mobile` (exact parity with polymorphic.js:645-650)
        let max_timing_skew = if is_fortress {
            f64::from(profile.max_worker_drift_ms.min(140))
        } else if matches!(profile.level, "strict" | "hardened") {
            f64::from(profile.max_worker_drift_ms.min(250))
        } else {
            f64::from(profile.max_worker_drift_ms)
        };
        if let Some(w_ms) = input.worker_gpu_ms {
            if w_ms.is_finite() && w_ms > 0.0 {
                let bad_main = match input.gl_ms {
                    Some(m_ms) if m_ms.is_finite() && m_ms >= 0.0 => {
                        (w_ms - m_ms).abs() > max_timing_skew.max(80.0)
                    }
                    _ => true,
                };
                if bad_main {
                    return hard_out(14, 32768, "WEBGL_TIMING_TAMPER", fp_notes);
                }
            }
        }

        if !is_mobile {
            let effective_ms = match (input.gl_ms, input.worker_gpu_ms) {
                (Some(m), Some(w)) if w.is_finite() && w > 0.0 && m.is_finite() && m >= 0.0 => {
                    Some(m.max(w))
                }
                (_, Some(w)) if w.is_finite() && w > 0.0 => Some(w),
                (Some(m), _) if m.is_finite() && m >= 0.0 => Some(m),
                _ => None,
            };
            let is_hw = is_desktop_hw_gpu(wr) || is_desktop_hw_gpu(wwr);
            let has_webgl_context = !wr.is_empty() || !wwr.is_empty();
            let explicit_bad_gl_ms = input.gl_ms.is_some_and(|m| !m.is_finite() || m < 0.0)
                || input
                    .worker_gpu_ms
                    .is_some_and(|w| !w.is_finite() || w < 0.0);
            if profile.require_gpu_timing
                && effective_ms.is_none()
                && (has_webgl_context || explicit_bad_gl_ms)
            {
                return hard_out(14, 32768, "WEBGL_GPU_TIMING_MISSING", fp_notes);
            }
            if let Some(eff_ms) = effective_ms {
                let is_hi = is_high_end_gpu(wr) || is_high_end_gpu(wwr);
                let ratio_ok = input
                    .cpu_ratio
                    .is_some_and(|r| r.is_finite() && r >= profile.gpu_cpu_contention_ratio);
                if profile.require_gpu_timing
                    && eff_ms > f64::from(profile.gpu_timing_max_ms)
                    && is_hw
                    && !ratio_ok
                {
                    return hard_out(14, 32768, "WEBGL_SW_CPU_CONTENTION", fp_notes);
                }
                if eff_ms > 140.0 && is_hi {
                    let mild = !is_fortress && eff_ms <= 260.0 && ratio_ok;
                    if !mild {
                        return hard_out(14, 32768, "WEBGL_GPU_TIMING_LIE", fp_notes);
                    }
                    t2_points += 1;
                    t2_score += 14;
                    t2_flags |= 32768;
                    t2_reasons.push("WEBGL_GPU_TIMING_LIE");
                }
            }
        }
    }

    // 5) Human Kinematics (exact parity with verifyHumanKinematics)
    if profile.require_human_kinematics {
        if input.kinematics_missing {
            return hard_out(8, 65536, "KINEMATICS_MISSING", fp_notes);
        }
        if let Some(ref kind) = input.kinematics_kind {
            if kind.trim().is_empty() {
                return hard_out(8, 65536, "KINEMATICS_MISSING", fp_notes);
            }
            if input.kinematics_trusted == Some(false) {
                return hard_out(8, 65536, "KINEMATICS_UNTRUSTED", fp_notes);
            }
            if input.kinematics_trusted.is_none() {
                fp_notes.push(
                    "kinematics_trusted was omitted; assumed isTrusted=true for partial log triage (pass kinematics_trusted=false to simulate synthetic untrusted events).".into(),
                );
            }
            match kind.as_str() {
                "p" => {
                    let n = input.kinematics_moves.unwrap_or(0);
                    let pl = input.kinematics_path_px.unwrap_or(0.0);
                    let sp = input.kinematics_span_ms.unwrap_or(0.0);
                    if !pl.is_finite()
                        || !sp.is_finite()
                        || n < 5
                        || pl < 16.0
                        || !(40.0..=120_000.0).contains(&sp)
                    {
                        if is_fortress {
                            return hard_out(8, 65536, "KINEMATICS_INSUFFICIENT_POINTER", fp_notes);
                        }
                        t2_points += 2;
                        t2_score += 8;
                        t2_flags |= 65536;
                        t2_reasons.push("KINEMATICS_INSUFFICIENT_POINTER");
                    } else if n >= 10
                        && pl >= 80.0
                        && input
                            .kinematics_max_dev
                            .is_none_or(|d| !d.is_finite() || d < 0.15)
                        && input
                            .kinematics_dt_cv
                            .is_none_or(|c| !c.is_finite() || c < 0.03)
                    {
                        if is_fortress {
                            return hard_out(8, 65536, "KINEMATICS_SYNTHETIC_LINEAR", fp_notes);
                        }
                        t2_points += 2;
                        t2_score += 8;
                        t2_flags |= 65536;
                        t2_reasons.push("KINEMATICS_SYNTHETIC_LINEAR");
                        fp_notes.push(
                            "Short linear vsync flicks receive a Tier-2 weight-2 soft denial (not an instant IP ban) outside fortress.".into(),
                        );
                    } else if profile.require_coalesced_pointer && is_chromium && !is_mobile {
                        let co = input.kinematics_coalesced.unwrap_or(-1);
                        let mv = input.kinematics_movement.unwrap_or(0.0);
                        if co < 0 || (co == 0 && (!mv.is_finite() || mv == 0.0)) {
                            return hard_out(
                                8,
                                65536,
                                "KINEMATICS_CDP_SYNTHETIC_POINTER",
                                fp_notes,
                            );
                        }
                    }
                }
                "t" => {
                    if input.kinematics_touch_contact != Some(true) {
                        return hard_out(8, 65536, "KINEMATICS_BAD_TOUCH", fp_notes);
                    }
                }
                "w" => {
                    let n = input.kinematics_moves.unwrap_or(0);
                    let dy = input.kinematics_path_px.unwrap_or(0.0);
                    if !dy.is_finite() || n < 1 || dy < 4.0 {
                        if is_fortress {
                            return hard_out(8, 65536, "KINEMATICS_BAD_WHEEL", fp_notes);
                        }
                        t2_points += 2;
                        t2_score += 8;
                        t2_flags |= 65536;
                        t2_reasons.push("KINEMATICS_BAD_WHEEL");
                    }
                }
                "k" => {
                    let n = input.kinematics_moves.unwrap_or(0);
                    if n < 1 {
                        if is_fortress {
                            return hard_out(8, 65536, "KINEMATICS_BAD_KEY", fp_notes);
                        }
                        t2_points += 2;
                        t2_score += 8;
                        t2_flags |= 65536;
                        t2_reasons.push("KINEMATICS_BAD_KEY");
                    }
                }
                "c" => {
                    let dw = input.kinematics_dwell_ms.unwrap_or(-1.0);
                    if !dw.is_finite() || dw < 0.0 {
                        return hard_out(8, 65536, "KINEMATICS_SYNTHETIC_CLICK", fp_notes);
                    }
                    if dw < 12.0 {
                        if is_fortress {
                            return hard_out(8, 65536, "KINEMATICS_SYNTHETIC_CLICK", fp_notes);
                        }
                        t2_points += 2;
                        t2_score += 8;
                        t2_flags |= 65536;
                        t2_reasons.push("KINEMATICS_SYNTHETIC_CLICK");
                        fp_notes.push(
                            "MacBook tap-to-click / keyboard activation can emit <12ms click dwell; ProxySnare issues a soft strike (no instant IP ban).".into(),
                        );
                    }
                }
                _ => return hard_out(8, 65536, "KINEMATICS_UNKNOWN_KIND", fp_notes),
            }
        }
    }

    // 6) Resolve 2-Tier outcome + v2.4.0 sliding advisory budget & dynamic PoW step-up
    if t2_points == 0 {
        let (next_pow, extra_pow) = compute_pow_for_state(
            &profile,
            input.prior_ua_strikes,
            input.prior_ua_tier,
            input.prior_ip_tier,
            input.prior_ua_advisories,
            input.prior_ip_advisories,
            input.prior_ip_trials,
        );
        return Ok(TriageTelemetryOutput {
            ok: true,
            verdict: "allow",
            hardness: profile.level,
            tier: 0,
            hard: false,
            score: 0,
            flags: 0,
            reason: "OK".into(),
            advisories: Vec::new(),
            advisory_budget_exceeded: false,
            next_pow_bits: next_pow,
            extra_pow_bits: extra_pow,
            fp_notes,
        });
    }

    if t2_points == 1 {
        let budget = advisory_budget_for(Some(&profile));
        let next_ua_adv = input.prior_ua_advisories.saturating_add(1);
        let next_ip_adv = input.prior_ip_advisories.saturating_add(1);
        let eff_max_ip_adv = if budget.max_advisories_per_ip == 0 {
            0
        } else if input.prior_ip_tier > 0 || input.prior_ip_hard_strikes > 0 {
            budget.tightened_max_advisories_per_ip
        } else {
            budget.max_advisories_per_ip
        };
        let exceeded = budget.max_advisories_per_ua == 0
            || input.prior_ua_strikes > 0
            || input.prior_ua_tier > 0
            || next_ua_adv > budget.max_advisories_per_ua
            || next_ip_adv > eff_max_ip_adv;

        if exceeded {
            let (next_pow, extra_pow, lockout) = simulate_failure_pow(&profile, &input, false, 1);
            if lockout {
                fp_notes.push(
                    "Lockout triggered immediately; next_pow_bits reflects the post-lockout PoW difficulty after lockout expiry.".into(),
                );
            }
            return Ok(TriageTelemetryOutput {
                ok: false,
                verdict: "soft_deny",
                hardness: profile.level,
                tier: 2,
                hard: false,
                score: t2_score,
                flags: t2_flags,
                reason: format!("ADVISORY_BUDGET:{}", t2_reasons.join("+")),
                advisories: t2_reasons,
                advisory_budget_exceeded: true,
                next_pow_bits: next_pow,
                extra_pow_bits: extra_pow,
                fp_notes,
            });
        }

        let (next_pow, extra_pow) = compute_pow_for_state(
            &profile,
            input.prior_ua_strikes,
            input.prior_ua_tier,
            input.prior_ip_tier,
            next_ua_adv,
            next_ip_adv,
            input.prior_ip_trials,
        );
        return Ok(TriageTelemetryOutput {
            ok: true,
            verdict: "advisory_allow",
            hardness: profile.level,
            tier: 2,
            hard: false,
            score: t2_score,
            flags: t2_flags,
            reason: "OK_ADVISORY".into(),
            advisories: t2_reasons,
            advisory_budget_exceeded: false,
            next_pow_bits: next_pow,
            extra_pow_bits: extra_pow,
            fp_notes,
        });
    }

    let (next_pow, extra_pow, lockout) = simulate_failure_pow(&profile, &input, false, 1);
    if lockout {
        fp_notes.push(
            "Lockout triggered immediately; next_pow_bits reflects the post-lockout PoW difficulty after lockout expiry.".into(),
        );
    }
    Ok(TriageTelemetryOutput {
        ok: false,
        verdict: "soft_deny",
        hardness: profile.level,
        tier: 2,
        hard: false,
        score: t2_score,
        flags: t2_flags,
        reason: t2_reasons.join("+"),
        advisories: t2_reasons,
        advisory_budget_exceeded: false,
        next_pow_bits: next_pow,
        extra_pow_bits: extra_pow,
        fp_notes,
    })
}

// =========================================================================
// HTTP Request Triage (Signals 1-3 + CORS preflight, parity with detector.js)
// =========================================================================

pub struct TriageRequestInput {
    pub mode: String,
    pub method: String,
    pub path: String,
    pub protected_paths: Vec<String>,
    pub headers: BTreeMap<String, String>,
    pub duplicate_host_header: bool,
    pub duplicate_content_length: bool,
    pub duplicate_ps_header: bool,
    pub body_len: usize,
    pub from_trusted_proxy: bool,
    pub is_trustworthy_origin: bool,
}

#[derive(Debug, Serialize)]
pub struct RequestSignalItem {
    pub code: &'static str,
    pub weight: u32,
}

#[derive(Debug, Serialize)]
pub struct TriageRequestOutput {
    pub ok: bool,
    pub blocked: bool,
    pub mode: &'static str,
    pub protected_route: bool,
    pub cors_preflight_exempt: bool,
    pub score: u32,
    pub threshold: u32,
    pub normalized_path: String,
    pub reasons: Vec<RequestSignalItem>,
    pub notes: Vec<String>,
}

fn decode_percent_once(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn strip_scheme_and_authority(raw_url: &str) -> String {
    let s = raw_url.trim_start();
    if s.is_empty() {
        return "/".to_string();
    }
    if s.starts_with('/') {
        return s.to_string();
    }
    let low = s.to_ascii_lowercase();
    let after_scheme = if low.starts_with("http:") {
        5
    } else if low.starts_with("https:") {
        6
    } else {
        return s.to_string();
    };
    let bytes = s.as_bytes();
    if after_scheme >= bytes.len() || !matches!(bytes[after_scheme], b'/' | b'\\') {
        return s.to_string();
    }
    let mut pos = after_scheme;
    while pos < bytes.len() && matches!(bytes[pos], b'/' | b'\\') {
        pos += 1;
    }
    let rest = &s[pos..];
    match rest.find(['/', '\\', '?', '#']) {
        None => "/".to_string(),
        Some(idx) => match rest.as_bytes()[idx] {
            b'/' => rest[idx..].to_string(),
            b'\\' => format!("/{}", &rest[idx + 1..]),
            _ => format!("/{}", &rest[idx..]),
        },
    }
}

fn clean_path_no_collapse(raw_path: &str) -> String {
    let mut s = raw_path.replace('\\', "/");
    if let Some(nul) = s.find('\0') {
        s.truncate(nul);
    }
    let segs: Vec<&str> = s
        .split('/')
        .map(|seg| seg.split(';').next().unwrap_or(seg))
        .filter(|seg| !seg.is_empty())
        .collect();
    if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    }
}

fn trim_segment_noise(path: &str) -> String {
    let segs: Vec<&str> = path
        .split('/')
        .map(|seg| seg.trim_end_matches(['.', ' ', '\t', '\n', '\r']))
        .filter(|seg| !seg.is_empty())
        .collect();
    if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    }
}

fn normalize_decoded_posix(decoded: &str) -> String {
    let replaced = decoded.replace('\0', "").replace('\\', "/");
    let mut segs: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        let base = seg.split(';').next().unwrap_or(seg);
        match base {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            s => segs.push(s),
        }
    }
    let out = if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    };
    out.replace('?', "%3F")
}

fn normalize_posix_path(raw: &str) -> String {
    let stripped = strip_scheme_and_authority(raw);
    let no_q = stripped.split('?').next().unwrap_or(&stripped);
    let dec = decode_percent_once(&decode_percent_once(no_q));
    normalize_decoded_posix(&dec)
}

fn expand_single_path(set: &mut BTreeSet<String>, raw_path: &str) {
    let add_decoded = |set: &mut BTreeSet<String>, dec: &str| {
        let n1 = normalize_decoded_posix(dec);
        let n2 = clean_path_no_collapse(dec);
        set.insert(trim_segment_noise(&n1));
        set.insert(trim_segment_noise(&n2));
        set.insert(n1);
        set.insert(n2);
        // Exact parity with detector.js:585-596: pre-collapse trailing-space normalization (catches `/public/..%20/api`).
        let space_trimmed: String = dec
            .replace('\0', "")
            .replace('\\', "/")
            .split('/')
            .map(|seg| seg.split(';').next().unwrap_or(seg).trim_end())
            .collect::<Vec<_>>()
            .join("/");
        if space_trimmed != dec {
            let n3 = normalize_decoded_posix(&space_trimmed);
            set.insert(trim_segment_noise(&n3));
            set.insert(n3);
        }
    };

    let n_raw = clean_path_no_collapse(raw_path);
    set.insert(trim_segment_noise(&n_raw));
    set.insert(n_raw);

    let dec = if let Some((before_h, after_h)) = raw_path.split_once('#') {
        let n_bh = clean_path_no_collapse(before_h);
        set.insert(trim_segment_noise(&n_bh));
        set.insert(n_bh);
        let dec_bh = decode_percent_once(&decode_percent_once(before_h));
        add_decoded(set, &dec_bh);
        let dec_ah = decode_percent_once(&decode_percent_once(after_h));
        format!("{dec_bh}#{dec_ah}")
    } else {
        decode_percent_once(&decode_percent_once(raw_path))
    };

    add_decoded(set, &dec);
    if let Some((before_nul, _)) = dec.split_once('\0') {
        add_decoded(set, before_nul);
    }
    if let Some((before_q, _)) = dec.split_once('?') {
        add_decoded(set, before_q);
    }
    if let Some((before_h, _)) = dec.split_once('#') {
        add_decoded(set, before_h);
    }
}

fn expand_path_candidates(raw_url: &str) -> Vec<String> {
    let stripped = strip_scheme_and_authority(raw_url);
    let raw_path = stripped.split('?').next().unwrap_or(&stripped);
    let mut set: BTreeSet<String> = BTreeSet::new();
    expand_single_path(&mut set, raw_path);
    // Exact parity with detector.js:625-634: protocol-relative `//host/api` host-authority tail expansion.
    let bytes = raw_path.as_bytes();
    if bytes.len() >= 2 && matches!(bytes[0], b'/' | b'\\') && matches!(bytes[1], b'/' | b'\\') {
        let mut lead = 0usize;
        while lead < bytes.len() && matches!(bytes[lead], b'/' | b'\\') {
            lead += 1;
        }
        if let Some(rel_cut) = raw_path[lead..].find(['/', '\\']) {
            expand_single_path(&mut set, &raw_path[lead + rel_cut..]);
        }
    }
    set.into_iter().collect()
}

fn prepare_protected_rules(rules: &[String]) -> Vec<String> {
    rules
        .iter()
        .map(|r| {
            let lr = r.trim().to_ascii_lowercase();
            if lr == "*" || lr == "/" {
                lr
            } else {
                lr.trim_end_matches('/').to_string()
            }
        })
        .collect()
}

fn is_path_protected_prepared(norm_path: &str, clean_rules: &[String]) -> bool {
    let lp = norm_path.to_ascii_lowercase();
    for r in clean_rules {
        if r == "*" || r == "/" {
            return true;
        }
        if let Some(rest) = lp.strip_prefix(r.as_str()) {
            if rest.is_empty() || rest.starts_with('/') {
                return true;
            }
        }
    }
    false
}

fn any_candidate_protected(raw_url: &str, clean_rules: &[String]) -> bool {
    expand_path_candidates(raw_url)
        .iter()
        .any(|cand| is_path_protected_prepared(cand, clean_rules))
}

fn normalize_host_default_port(raw_host: &str, protocol: Option<&str>) -> String {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return String::new();
    }
    let low = trimmed.to_ascii_lowercase();
    let (canon_host, port_opt) = if let Some(after_open) = low.strip_prefix('[') {
        let Some((inner, tail)) = after_open.split_once(']') else {
            return String::new();
        };
        let Ok(v6) = inner.parse::<Ipv6Addr>() else {
            return String::new();
        };
        let port = if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else if tail.is_empty() {
            None
        } else {
            return String::new();
        };
        (format!("[{v6}]"), port)
    } else if let Some((h, p)) = low.rsplit_once(':') {
        if h.contains(':') || h.is_empty() {
            return String::new();
        }
        (h.to_string(), Some(p))
    } else {
        (low, None)
    };
    if !canon_host.starts_with('[')
        && !canon_host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return String::new();
    }
    let Some(p_str) = port_opt else {
        return canon_host;
    };
    if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
        return String::new();
    }
    let Ok(port) = p_str.parse::<u16>() else {
        return String::new();
    };
    if port == 0 {
        return String::new();
    }
    let is_default = match protocol {
        Some("http:") => port == 80,
        Some("https:") => port == 443,
        _ => port == 80 || port == 443,
    };
    if is_default {
        canon_host
    } else {
        format!("{canon_host}:{port}")
    }
}

fn parse_http_origin_host(origin_raw: &str) -> String {
    let s = origin_raw.trim();
    if s.is_empty()
        || s.contains('?')
        || s.contains('#')
        || s.contains('@')
        || s.contains('\\')
        || s.ends_with('/')
    {
        return String::new();
    }
    let low = s.to_ascii_lowercase();
    let (proto, rest) = if let Some(r) = low.strip_prefix("https://") {
        ("https:", r)
    } else if let Some(r) = low.strip_prefix("http://") {
        ("http:", r)
    } else {
        return String::new();
    };
    if rest.is_empty() || rest.contains('/') || rest.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return String::new();
    }
    normalize_host_default_port(rest, Some(proto))
}

const MAX_OVERRIDE_PARTS: usize = 16;

/// Exact parity with `appendOverrideCandidatesBounded` + `hasProtectedOverrideHeader` in `detector.js:252-300`:
/// shares one `MAX_OVERRIDE_PARTS = 16` candidate budget across `x-original-url` and `x-rewrite-url`
/// (including each header's trimmed whole value as an entry) and fails closed on overflow.
fn append_override_candidates_bounded<'a>(dest: &mut Vec<&'a str>, raw: &'a str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if dest.len() >= MAX_OVERRIDE_PARTS {
        return true;
    }
    dest.push(trimmed);
    if trimmed.contains(',') {
        let mut commas_seen = 0usize;
        let mut parts_seen = 0usize;
        let mut iter = trimmed.split(',').peekable();
        while let Some(part) = iter.next() {
            if iter.peek().is_some() {
                commas_seen += 1;
                if commas_seen > MAX_OVERRIDE_PARTS {
                    return true;
                }
            }
            let pt = part.trim();
            if !pt.is_empty() {
                parts_seen += 1;
                if parts_seen > MAX_OVERRIDE_PARTS || dest.len() >= MAX_OVERRIDE_PARTS {
                    return true;
                }
                dest.push(pt);
            }
        }
    }
    false
}

fn has_protected_override_headers(orig: &str, rew: &str, clean_rules: &[String]) -> bool {
    let mut list: Vec<&str> = Vec::with_capacity(MAX_OVERRIDE_PARTS);
    if append_override_candidates_bounded(&mut list, orig)
        || append_override_candidates_bounded(&mut list, rew)
    {
        return true;
    }
    list.into_iter()
        .any(|cand| any_candidate_protected(cand, clean_rules))
}

fn is_canonical_ps_header(kl: &str) -> bool {
    matches!(
        kl,
        "x-ps-session"
            | "x-ps-seq"
            | "x-ps-ts"
            | "x-ps-nonce"
            | "x-ps-canary"
            | "x-ps-proof"
            | "x-ps-ctx"
    )
}

fn is_valid_ps_seq(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 15
        && !raw.contains('|')
        && raw.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_ps_ts(raw: &str) -> bool {
    if raw.is_empty() || raw.contains('|') {
        return false;
    }
    if let Some((whole, frac)) = raw.split_once('.') {
        (1..=15).contains(&whole.len())
            && whole.bytes().all(|b| b.is_ascii_digit())
            && (1..=4).contains(&frac.len())
            && frac.bytes().all(|b| b.is_ascii_digit())
    } else {
        (1..=15).contains(&raw.len()) && raw.bytes().all(|b| b.is_ascii_digit())
    }
}

fn is_cli_or_proxy_ua(ua: &str, sec_ch_ua: &str) -> bool {
    let u = ua.trim().to_ascii_lowercase();
    let ch = sec_ch_ua.to_ascii_lowercase();
    if u.is_empty() {
        return true;
    }
    const NEEDLES: &[&str] = &[
        "burp",
        "caido",
        "mitmproxy",
        "sqlmap",
        "ffuf",
        "nuclei",
        "curl/",
        "wget/",
        "python-requests",
        "python-urllib",
        "python-httpx",
        "aiohttp",
        "go-http-client",
        "httpie",
        "libwww-perl",
        "java/",
        "okhttp",
        "axios/",
        "node-fetch",
        "undici",
        "insomnia",
        "postman",
        "headlesschrome",
        "playwright",
        "puppeteer",
        "phantomjs",
        "slimerjs",
    ];
    NEEDLES.iter().any(|n| u.contains(n)) || ch.contains("headlesschrome")
}

fn is_ai_crawler_ua(ua: &str, sec_ch_ua: &str) -> bool {
    let u = ua.trim().to_ascii_lowercase();
    let ch = sec_ch_ua.to_ascii_lowercase();
    const NEEDLES: &[&str] = &[
        "firecrawl",
        "mendable",
        "apify",
        "crawlee",
        "browserless",
        "scrapingbee",
        "zenrows",
        "brightdata",
        "oxylabs",
        "stagehand",
        "browser-use",
        "browseruse",
        "steel-browser",
        "steelbrowser",
        "gptbot",
        "oai-searchbot",
        "chatgpt-user",
        "claudebot",
        "claude-web",
        "anthropic-ai",
        "perplexitybot",
        "ccbot",
        "bytespider",
        "diffbot",
        "scrapy",
        "colly",
        "zyte",
        "phantombuster",
        "hyperbrowser",
        "browserbase",
    ];
    NEEDLES.iter().any(|n| u.contains(n) || ch.contains(n))
}

fn parse_major_after(ua: &str, token: &str) -> u32 {
    let low = ua.to_ascii_lowercase();
    let Some(idx) = low.find(token) else {
        return 0;
    };
    let rest = &low[idx + token.len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().unwrap_or(0)
}

fn parse_ps_ctx(raw: &str) -> Option<(bool, bool, bool, u32, bool)> {
    // Format: ce=[01];cdp=[01];ug=[01];ga=<1..7 digits>[;ik=[01]]
    let mut parts = raw.split(';');
    let ce = match parts.next()? {
        "ce=0" => false,
        "ce=1" => true,
        _ => return None,
    };
    let cdp = match parts.next()? {
        "cdp=0" => false,
        "cdp=1" => true,
        _ => return None,
    };
    let ug = match parts.next()? {
        "ug=0" => false,
        "ug=1" => true,
        _ => return None,
    };
    let ga_str = parts.next()?.strip_prefix("ga=")?;
    if ga_str.is_empty() || ga_str.len() > 7 || !ga_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let ga: u32 = ga_str.parse().ok()?;
    let ik = match parts.next() {
        None => false,
        Some("ik=0") => false,
        Some("ik=1") => true,
        Some(_) => return None,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((ce, cdp, ug, ga, ik))
}

pub fn triage_request(input: TriageRequestInput) -> Result<TriageRequestOutput, String> {
    if input.path.len() > 8192 {
        return Err("path exceeds maximum length of 8192 bytes".into());
    }
    if input.headers.len() > 128 {
        return Err("headers exceeds maximum of 128 entries".into());
    }
    if input.protected_paths.len() > 64 {
        return Err("protected_paths exceeds maximum of 64 entries".into());
    }
    for (k, v) in &input.headers {
        if k.len() > 256 || v.len() > 8192 {
            return Err("header key (>256B) or value (>8192B) exceeds safety limit".into());
        }
    }
    for r in &input.protected_paths {
        if r.len() > 512 {
            return Err("protected_paths entry exceeds 512 byte safety limit".into());
        }
    }
    let preset = resolve_preset(&input.mode, None, None, None, None)?;
    let method = input.method.trim().to_ascii_uppercase();
    if method.is_empty() || method.len() > 24 || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err("method must be a valid HTTP verb (e.g. GET, POST, OPTIONS)".into());
    }
    let raw_rules = if input.protected_paths.is_empty() {
        vec!["/api".to_string()]
    } else {
        input.protected_paths
    };
    let clean_rules = prepare_protected_rules(&raw_rules);
    let norm_path = normalize_posix_path(&input.path);
    let safe_norm_path = sanitize_untrusted_text(&norm_path, 256);
    if preset.mode == "off" {
        return Ok(TriageRequestOutput {
            ok: true,
            blocked: false,
            mode: preset.mode,
            protected_route: any_candidate_protected(&input.path, &clean_rules),
            cors_preflight_exempt: false,
            score: 0,
            threshold: preset.threshold,
            normalized_path: safe_norm_path,
            reasons: Vec::new(),
            notes: Vec::new(),
        });
    }

    let mut hdrs: BTreeMap<String, String> = BTreeMap::new();
    let mut proxy_leaks: BTreeSet<String> = BTreeSet::new();
    let mut has_crawler_prefix = false;
    let mut has_any_ps_header = false;
    for (k, v) in &input.headers {
        let kl = k.trim().to_ascii_lowercase();
        if matches!(
            kl.as_str(),
            "proxy-connection"
                | "x-burp-header"
                | "x-burp-collaborator"
                | "x-caido-id"
                | "x-caido-replay"
                | "x-mitmproxy"
        ) {
            proxy_leaks.insert(kl.clone());
        }
        if kl.starts_with("x-firecrawl-")
            || kl.starts_with("x-apify-")
            || kl.starts_with("x-browserless-")
            || kl.starts_with("x-scrapingbee-")
        {
            has_crawler_prefix = true;
        }
        if is_canonical_ps_header(&kl) && !v.trim().is_empty() {
            has_any_ps_header = true;
        }
        hdrs.entry(kl)
            .and_modify(|prev| {
                if !v.is_empty() {
                    if !prev.is_empty() {
                        prev.push_str(", ");
                    }
                    prev.push_str(v);
                }
            })
            .or_insert_with(|| v.clone());
    }
    let get_h = |name: &str| hdrs.get(name).map(String::as_str).unwrap_or("");

    let override_targets_protected = has_protected_override_headers(
        get_h("x-original-url"),
        get_h("x-rewrite-url"),
        &clean_rules,
    );
    let is_protected =
        any_candidate_protected(&input.path, &clean_rules) || override_targets_protected;

    let mut score = 0u32;
    let mut reasons: Vec<RequestSignalItem> = Vec::new();
    let mut push = |code: &'static str, weight: u32| {
        score = score.saturating_add(weight);
        reasons.push(RequestSignalItem { code, weight });
    };

    // Signal 1: Smuggling, Overrides, Proxy Header Leaks, Duplicate Sensitive Headers
    let cl = get_h("content-length").trim();
    let te = get_h("transfer-encoding").trim().to_ascii_lowercase();
    if !cl.is_empty() && !te.is_empty() {
        push("CL_TE_SMUGGLING", 10);
    }
    if override_targets_protected {
        push("PROXY_PATH_OVERRIDE_HEADER", 6);
    }
    let mut ov_count = 0usize;
    let mut ov_mismatch = false;
    let mut ov_mutating = false;
    for k in [
        "x-http-method-override",
        "x-method-override",
        "x-http-method",
    ] {
        let v = get_h(k).trim().to_ascii_uppercase();
        if v.is_empty() {
            continue;
        }
        ov_count += 1;
        if v != method {
            ov_mismatch = true;
        }
        if matches!(v.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
            ov_mutating = true;
        }
    }
    if is_protected && ov_count > 0 && (ov_count > 1 || ov_mismatch) {
        push("METHOD_OVERRIDE_DENIED", 6);
    }
    for _ in &proxy_leaks {
        push("PROXY_HEADER_LEAK", 5);
    }
    if input.duplicate_host_header {
        push("DUPLICATE_HOST_HEADER", 8);
    }
    if input.duplicate_content_length {
        push("DUPLICATE_CONTENT_LENGTH", 8);
    }
    if input.duplicate_ps_header {
        push("REPEATER_BODY_OR_PATH_TAMPERED", 10);
    }

    let ua = get_h("user-agent");
    let sec_ch_ua = get_h("sec-ch-ua");
    let cli_ua = is_cli_or_proxy_ua(ua, sec_ch_ua);
    let ai_crawler =
        preset.block_ai_crawlers && (has_crawler_prefix || is_ai_crawler_ua(ua, sec_ch_ua));
    let claims_modern = !cli_ua
        && !ai_crawler
        && (parse_major_after(ua, "chrome/") >= 80 || parse_major_after(ua, "firefox/") >= 90);
    let conn = get_h("connection").trim().to_ascii_lowercase();
    let sfs = get_h("sec-fetch-site").trim().to_ascii_lowercase();
    let sfm = get_h("sec-fetch-mode").trim().to_ascii_lowercase();

    // Strict CORS preflight exemption (exact parity with detector.js:1721-1765)
    let acrm = get_h("access-control-request-method").trim();
    if method == "OPTIONS" && !acrm.is_empty() {
        let host_hdr = normalize_host_default_port(get_h("host"), None);
        let xfh_first = if input.from_trusted_proxy {
            let first = get_h("x-forwarded-host").split(',').next().unwrap_or("");
            normalize_host_default_port(first, None)
        } else {
            String::new()
        };
        let origin_host = parse_http_origin_host(get_h("origin"));
        let is_same_origin = !origin_host.is_empty()
            && ((!host_hdr.is_empty() && origin_host == host_hdr)
                || (!xfh_first.is_empty() && origin_host == xfh_first));
        let has_body_hdr = !te.is_empty() || (!cl.is_empty() && !cl.bytes().all(|b| b == b'0'));
        let is_cors_preflight = !origin_host.is_empty()
            && !is_same_origin
            && input.body_len == 0
            && !has_body_hdr
            && ov_count == 0
            && proxy_leaks.is_empty()
            && !has_any_ps_header
            && !cli_ua
            && !ai_crawler
            && (!claims_modern
                || !input.is_trustworthy_origin
                || (sfm == "cors"
                    && (preset.mode == "balanced" || conn != "close" || input.from_trusted_proxy)));
        if is_cors_preflight {
            let blocked = preset.mode != "monitor" && score >= preset.threshold;
            return Ok(TriageRequestOutput {
                ok: !blocked,
                blocked,
                mode: preset.mode,
                protected_route: is_protected,
                cors_preflight_exempt: true,
                score,
                threshold: preset.threshold,
                normalized_path: safe_norm_path,
                reasons,
                notes: Vec::new(),
            });
        }
    }

    // Signal 2: AI Crawler & Repeater / CLI Wire Contradictions
    if ai_crawler {
        push("AI_CRAWLER_OR_SCRAPER_DENIED", 6);
    }
    if claims_modern {
        if sfs.is_empty() && sfm.is_empty() && (is_protected || !proxy_leaks.is_empty()) {
            push("FETCH_METADATA_MISSING", 4);
        }
        if is_protected && sfs.contains("cross-site") {
            push("CROSS_SITE_REQUEST_BLOCKED", 6);
        }
        if conn == "close" && (is_protected || !proxy_leaks.is_empty()) && !input.from_trusted_proxy
        {
            push("REPEATER_CONNECTION_CLOSE", 3);
        }
        if input.body_len > 0
            && input.body_len < 512
            && te.contains("chunked")
            && !input.from_trusted_proxy
        {
            push("PROXY_CHUNKED_TINY_BODY", 2);
        }
        let sec_plat = get_h("sec-ch-ua-platform")
            .replace('"', "")
            .trim()
            .to_ascii_lowercase();
        if !sec_plat.is_empty() {
            let ua_linux = ua.contains("Linux") && !ua.contains("Android");
            let ua_win = ua.contains("Windows NT");
            let ua_mac = ua.contains("Macintosh");
            if (ua_linux && matches!(sec_plat.as_str(), "windows" | "macos"))
                || (ua_win && matches!(sec_plat.as_str(), "linux" | "macos"))
                || (ua_mac && matches!(sec_plat.as_str(), "windows" | "linux"))
            {
                push("UA_PLATFORM_CONTRADICTION", 5);
            }
        }
    } else if cli_ua && is_protected {
        push("NON_BROWSER_REPLAY_CLIENT", 6);
    }

    // Signal 3: Proof-of-Freshness syntax + X-PS-Ctx runtime provenance
    let mut notes: Vec<String> = Vec::new();
    if is_protected || has_any_ps_header {
        let sid = get_h("x-ps-session").trim();
        let seq = get_h("x-ps-seq").trim();
        let ts = get_h("x-ps-ts").trim();
        let nonce = get_h("x-ps-nonce").trim();
        let canary = get_h("x-ps-canary").trim();
        let proof = get_h("x-ps-proof").trim();
        let ctx_raw = get_h("x-ps-ctx").trim();

        if sid.is_empty()
            || seq.is_empty()
            || ts.is_empty()
            || nonce.is_empty()
            || canary.is_empty()
            || proof.is_empty()
        {
            if is_protected {
                push(
                    "REPEATER_PROOF_MISSING",
                    if matches!(preset.mode, "strict" | "paranoid") {
                        8
                    } else {
                        6
                    },
                );
            }
        } else {
            let sid_ok =
                (16..=64).contains(&sid.len()) && sid.bytes().all(|b| b.is_ascii_hexdigit());
            let nonce_ok = (8..=64).contains(&nonce.len())
                && nonce
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
            let canary_ok =
                (16..=64).contains(&canary.len()) && canary.bytes().all(|b| b.is_ascii_hexdigit());
            let proof_ok = proof.len() == 64 && proof.bytes().all(|b| b.is_ascii_hexdigit());
            let ctx_parsed = if ctx_raw.is_empty() {
                None
            } else {
                parse_ps_ctx(ctx_raw)
            };
            let ctx_bad = !ctx_raw.is_empty() && ctx_parsed.is_none();
            let pipe_bad = seq.contains('|') || ts.contains('|');

            if !sid_ok || !nonce_ok || !canary_ok || !proof_ok || ctx_bad || pipe_bad {
                push("REPEATER_BODY_OR_PATH_TAMPERED", 10);
            } else {
                let seq_ok = is_valid_ps_seq(seq);
                let ts_ok = is_valid_ps_ts(ts);
                if !seq_ok {
                    push("REPEATER_SEQ_REPLAY", 8);
                }
                if !ts_ok {
                    push("INTERCEPT_HOLD_OR_STALE_REPLAY", 6);
                }
                if seq_ok && ts_ok {
                    notes.push(
                        "Stateless triage verified X-PS-* syntax and X-PS-Ctx only; HMAC proof, session lookup, nonce replay, canary rotation, and freshness window require the live ProxySnare session store.".into(),
                    );
                }
                let mut ug_ok = false;
                let mut ga_val = 999_999u32;
                if ctx_raw.is_empty() && preset.require_signed_context {
                    push("CONTEXT_HEADER_MISSING", 6);
                } else if let Some((ce, cdp, ug, ga, ik)) = ctx_parsed {
                    ug_ok = ug;
                    ga_val = ga;
                    if ce {
                        let w = if preset.block_console_eval {
                            if preset.mode == "paranoid" {
                                10
                            } else {
                                8
                            }
                        } else {
                            2
                        };
                        push("CONSOLE_EVAL_DETECTED", w);
                    }
                    if cdp && (preset.block_cdp_active || !preset.allow_devtools) {
                        let w = if preset.block_cdp_active {
                            if preset.mode == "strict" {
                                4
                            } else {
                                6
                            }
                        } else {
                            1
                        };
                        push("CDP_ACTIVE_DETECTED", w);
                    }
                    if ik {
                        push("SYNTHETIC_INTERACTION", 6);
                    }
                }
                // Enforce requireUserGestureOnMutate unconditionally after X-PS-Ctx evaluation
                // (exact parity with detector.js:1945-1962: paranoid POST missing X-PS-Ctx fires BOTH!)
                let mutating =
                    matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") || ov_mutating;
                if preset.require_user_gesture_on_mutate
                    && mutating
                    && (ctx_parsed.is_none()
                        || !ug_ok
                        || u64::from(ga_val) > preset.user_gesture_window_ms)
                {
                    push("MUTATION_WITHOUT_USER_GESTURE", 6);
                }
            }
        }
    }

    let blocked = preset.mode != "monitor" && score >= preset.threshold;
    Ok(TriageRequestOutput {
        ok: !blocked,
        blocked,
        mode: preset.mode,
        protected_route: is_protected,
        cors_preflight_exempt: false,
        score,
        threshold: preset.threshold,
        normalized_path: safe_norm_path,
        reasons,
        notes,
    })
}

// =========================================================================
// Static Workspace Audit (PS001-PS009)
// =========================================================================

#[derive(Debug, Clone, Serialize)]
pub struct AuditFinding {
    pub rule: &'static str,
    pub severity: &'static str,
    pub file: String,
    pub line: Option<usize>,
    pub message: &'static str,
    pub remediation: &'static str,
}

#[derive(Debug, Serialize)]
pub struct AuditCounts {
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

#[derive(Debug, Serialize)]
pub struct AuditWorkspaceOutput {
    pub ok: bool,
    pub root_rel: String,
    pub files_scanned: usize,
    pub total_findings: usize,
    pub truncated: bool,
    pub counts: AuditCounts,
    pub findings: Vec<AuditFinding>,
}

fn is_skipped_audit_dir(name: &str, is_workspace_root: bool) -> bool {
    (name.starts_with('.') && !(is_workspace_root && name == ".github"))
        || matches!(
            name,
            "node_modules" | "target" | "dist" | "build" | "coverage" | "vendor"
        )
}

fn is_lockfile_name(low: &str) -> bool {
    matches!(
        low,
        "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "cargo.lock"
            | "composer.lock"
            | "poetry.lock"
            | "bun.lock"
    )
}

fn is_reverse_proxy_filename(low: &str) -> bool {
    low == "caddyfile"
        || low == "haproxy.cfg"
        || (low.starts_with("nginx") && low.ends_with(".conf"))
        || low.starts_with("traefik.")
}

fn is_scannable_ext(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if name.starts_with('.') {
        return false;
    }
    let low = name.to_ascii_lowercase();
    if is_lockfile_name(&low) {
        return false;
    }
    if low == "dockerfile"
        || low.starts_with("dockerfile.")
        || low.ends_with(".dockerfile")
        || matches!(low.as_str(), "docker-compose.yml" | "docker-compose.yaml")
        || is_reverse_proxy_filename(&low)
    {
        return true;
    }
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some(
            "js" | "cjs"
                | "mjs"
                | "ts"
                | "tsx"
                | "jsx"
                | "html"
                | "htm"
                | "vue"
                | "svelte"
                | "astro"
                | "ejs"
                | "hbs"
                | "json"
                | "yml"
                | "yaml"
                | "toml"
                | "sh"
                | "bash"
                | "conf"
                | "service"
        )
    )
}

fn is_test_path(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    let segments: Vec<&str> = low.split('/').collect();
    if segments.iter().any(|s| {
        matches!(
            *s,
            "test"
                | "tests"
                | "__tests__"
                | "__mocks__"
                | "fixtures"
                | "mocks"
                | "e2e"
                | "playwright"
                | "cypress"
        )
    }) {
        return true;
    }
    let fname = segments.last().copied().unwrap_or("");
    fname.contains(".test.") || fname.contains(".spec.")
}

fn severity_rank(sev: &str) -> u8 {
    match sev {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    }
}

fn extract_flag_value(line: &str, flag: &str) -> Option<String> {
    let idx = line.find(flag)?;
    let rest = line[idx + flag.len()..].trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
    let tok = if let Some(q) = rest.chars().next().filter(|&c| c == '"' || c == '\'') {
        let after = &rest[1..];
        let end = after.find(q)?;
        after[..end].trim()
    } else {
        rest.split_whitespace()
            .next()?
            .trim_matches(|c| matches!(c, ',' | ';'))
    };
    if tok.is_empty() {
        None
    } else {
        Some(tok.to_string())
    }
}

fn extract_js_string_prop(line: &str, prop: &str) -> Option<String> {
    let idx = line.find(prop)?;
    let mut rest = line[idx + prop.len()..].trim_start();
    if let Some(after_q) = rest.strip_prefix('"').or_else(|| rest.strip_prefix('\'')) {
        rest = after_q.trim_start();
    }
    let rest = rest.strip_prefix(':')?.trim_start();
    let quote = rest.chars().next()?;
    if !matches!(quote, '"' | '\'') {
        return None;
    }
    let after = &rest[1..];
    let end = after.find(quote)?;
    let val = after[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn normalize_exec_array(trimmed: &str) -> String {
    let low = trimmed.to_ascii_lowercase();
    let is_exec_prefix = low.starts_with("cmd ")
        || low.starts_with("entrypoint ")
        || low.starts_with("command:")
        || low.starts_with("entrypoint:")
        || low.starts_with("args:");
    if is_exec_prefix {
        if let (Some(open), Some(close)) = (trimmed.find('['), trimmed.rfind(']')) {
            if close > open {
                if let Ok(Value::Array(items)) =
                    serde_json::from_str::<Value>(&trimmed[open..=close])
                {
                    let toks: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
                    if !toks.is_empty() && toks.len() == items.len() {
                        return toks.join(" ");
                    }
                }
            }
        }
    }
    trimmed.to_string()
}

fn normalize_compact_props(low: &str) -> String {
    let compact: String = low.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let bytes = compact.as_bytes();
    let mut out = String::with_capacity(compact.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let q = bytes[i];
        if q == b'"' || q == b'\'' {
            if let Some(rel_end) = bytes[i + 1..].iter().position(|&b| b == q) {
                let end = i + 1 + rel_end;
                let inner = &compact[i + 1..end];
                if bytes.get(end + 1) == Some(&b':')
                    && !inner.is_empty()
                    && inner
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                {
                    out.push_str(inner);
                    i = end + 1;
                    continue;
                }
            }
        }
        let ch = compact[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn find_closing_backtick(rest: &str) -> usize {
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let mut escaped = false;
    while i < bytes.len() {
        if escaped {
            escaped = false;
        } else if bytes[i] == b'\\' {
            escaped = true;
        } else if bytes[i] == b'`' {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

fn has_hardcoded_secret_prop(compact: &str) -> bool {
    let bytes = compact.as_bytes();
    for (idx, _) in compact.match_indices("secret:") {
        if idx > 0 && is_word_byte(bytes[idx - 1]) {
            continue;
        }
        let val_pos = idx + "secret:".len();
        if let Some(&q) = bytes.get(val_pos) {
            if matches!(q, b'"' | b'\'' | b'`') {
                let rest = &compact[val_pos + 1..];
                if q == b'`' {
                    let end = find_closing_backtick(rest);
                    if rest[..end].contains("${") {
                        continue;
                    }
                }
                return true;
            }
        }
    }
    false
}

fn line_has_multi_replica(low: &str) -> bool {
    if let Some(idx) = low.find("replicas:") {
        let val = low[idx + "replicas:".len()..].trim_start();
        let digits: String = val.chars().take_while(char::is_ascii_digit).collect();
        if let Ok(n) = digits.parse::<u32>() {
            return n > 1;
        }
        // Env template like `replicas: ${REPLICAS}`: treat as potential multi-replica.
        return !val.is_empty() && !val.starts_with('0') && !val.starts_with('1');
    }
    false
}

fn contains_word_pm2(low: &str) -> bool {
    let bytes = low.as_bytes();
    for (idx, _) in low.match_indices("pm2") {
        let left_ok = idx == 0 || !is_word_byte(bytes[idx - 1]);
        let right_ok = idx + 3 >= bytes.len() || !is_word_byte(bytes[idx + 3]);
        if left_ok && right_ok {
            return true;
        }
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommentStyle {
    /// JS/TS/CSS/JSON: `//`, `/* ... */`, and multiline backtick template literals.
    CStyle,
    /// HTML/Vue/Svelte/Astro: `<!-- ... -->`, `//`, `/* ... */`, and backtick template literals.
    Html,
    /// Shell/YAML/TOML/Dockerfile/conf/service: `#` line comments only (preserves `src/*` globs).
    HashOnly,
}

fn comment_style_for_path(path: &Path) -> CommentStyle {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" | "css" | "json") => CommentStyle::CStyle,
        Some("html" | "htm" | "vue" | "svelte" | "astro" | "ejs" | "hbs") => CommentStyle::Html,
        _ => CommentStyle::HashOnly,
    }
}

fn line_has_vb_call(low: &str) -> bool {
    low.contains("createveilbreak")
        || low.contains("<veil-break")
        || low.contains("veilbreak protect")
        || low.contains("veilbreak.js protect")
}

fn line_has_ps_call(low: &str) -> bool {
    low.contains("createproxysnare")
        || low.contains("createunified")
        || low.contains("proxysnare protect")
        || low.contains("proxysnare.js protect")
}

/// Strip comments on one line using language-appropriate syntax while preserving quoted strings
/// and multiline JS template literals, handling line comments before block/HTML comment openers.
fn strip_line_comments(
    line: &str,
    style: CommentStyle,
    in_block_comment: &mut bool,
    in_html_comment: &mut bool,
    in_template: &mut bool,
) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    while i < bytes.len() {
        if *in_block_comment {
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                *in_block_comment = false;
                out.push(' ');
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if *in_html_comment {
            if i + 2 < bytes.len()
                && bytes[i] == b'-'
                && bytes[i + 1] == b'-'
                && bytes[i + 2] == b'>'
            {
                *in_html_comment = false;
                out.push(' ');
                i += 3;
            } else {
                i += 1;
            }
            continue;
        }
        if *in_template {
            let ch = line[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'`' {
                *in_template = false;
            }
            i += ch.len_utf8();
            continue;
        }
        if let Some(q) = quote {
            let ch = line[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == q {
                quote = None;
            }
            i += ch.len_utf8();
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            quote = Some(bytes[i]);
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }
        if style == CommentStyle::CStyle && bytes[i] == b'`' {
            *in_template = true;
            out.push('`');
            i += 1;
            continue;
        }
        // Discard line comments before their contents can open block or HTML comments.
        if style == CommentStyle::HashOnly
            && bytes[i] == b'#'
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
        {
            break;
        }
        if style == CommentStyle::CStyle
            && i + 1 < bytes.len()
            && bytes[i] == b'/'
            && bytes[i + 1] == b'/'
            && !(i > 0 && matches!(bytes[i - 1], b':' | b'\\'))
        {
            break;
        }
        if style == CommentStyle::CStyle
            && i + 1 < bytes.len()
            && bytes[i] == b'/'
            && bytes[i + 1] == b'*'
            && !(i > 0 && bytes[i - 1] == b'\\')
        {
            *in_block_comment = true;
            i += 2;
            continue;
        }
        if style == CommentStyle::Html && i + 3 < bytes.len() && &bytes[i..i + 4] == b"<!--" {
            *in_html_comment = true;
            i += 4;
            continue;
        }
        let ch = line[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Fold shell `\` line continuations, exec-form arrays, and YAML `command:`/`entrypoint:`/`args:` blocks
/// while stripping comments using language-appropriate syntax.
fn collect_logical_lines(text: &str, is_yaml: bool, style: CommentStyle) -> Vec<(usize, String)> {
    let raw_lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::with_capacity(raw_lines.len());
    let mut in_block_comment = false;
    let mut in_html_comment = false;
    let mut in_template = false;
    let mut i = 0usize;

    while i < raw_lines.len() {
        let start_ln = i + 1;
        let line = raw_lines[i];
        let uncommented = strip_line_comments(
            line,
            style,
            &mut in_block_comment,
            &mut in_html_comment,
            &mut in_template,
        );
        let trimmed = uncommented.trim();

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // Fold backslash line continuations while advancing lexical comment/template state
        // through every consumed physical line.
        if trimmed.ends_with('\\') {
            let mut acc = trimmed.trim_end_matches('\\').trim_end().to_string();
            i += 1;
            let mut joined = 0usize;
            while i < raw_lines.len() && joined < 16 {
                let next_uncommented = strip_line_comments(
                    raw_lines[i],
                    style,
                    &mut in_block_comment,
                    &mut in_html_comment,
                    &mut in_template,
                );
                let next_t = next_uncommented.trim();
                let cont = next_t.ends_with('\\');
                let piece = next_t.trim_end_matches('\\').trim();
                if !piece.is_empty() {
                    acc.push(' ');
                    acc.push_str(piece);
                }
                i += 1;
                joined += 1;
                if !cont {
                    break;
                }
            }
            out.push((start_ln, acc));
            continue;
        }

        let yaml_block_key = is_yaml
            && ["command:", "entrypoint:", "args:"].iter().any(|k| {
                trimmed == *k
                    || trimmed.strip_prefix(k).is_some_and(|rest| {
                        rest.trim_start().starts_with('|') || rest.trim_start().starts_with('>')
                    })
            });
        if yaml_block_key {
            let base_indent = line.len() - line.trim_start().len();
            let mut acc = String::new();
            i += 1;
            let mut joined = 0usize;
            while i < raw_lines.len() && joined < 24 {
                let nl = raw_lines[i];
                let nt = nl.trim();
                if nt.is_empty() || nt.starts_with('#') {
                    i += 1;
                    continue;
                }
                let n_indent = nl.len() - nl.trim_start().len();
                if n_indent <= base_indent {
                    break;
                }
                let piece = nt
                    .strip_prefix("- ")
                    .unwrap_or(nt)
                    .trim_matches(|c| c == '"' || c == '\'');
                if !acc.is_empty() {
                    acc.push(' ');
                }
                acc.push_str(piece);
                i += 1;
                joined += 1;
            }
            if !acc.is_empty() {
                out.push((start_ln, acc));
            }
            continue;
        }

        out.push((start_ln, normalize_exec_array(trimmed)));
        i += 1;
    }

    out
}

fn line_has_non_enforcing_mode(low: &str, compact: &str) -> bool {
    low.contains("--mode off")
        || low.contains("--mode monitor")
        || low.contains("--mode observe")
        || low.contains("--mode=off")
        || low.contains("--mode=monitor")
        || low.contains("--mode=observe")
        || compact.contains("mode:\"off\"")
        || compact.contains("mode:'off'")
        || compact.contains("mode:\"monitor\"")
        || compact.contains("mode:'monitor'")
        || compact.contains("mode:\"observe\"")
        || compact.contains("mode:'observe'")
}

fn line_has_effective_trust_proxy(low: &str, compact: &str) -> bool {
    if low.contains("--trust-proxy") {
        return true;
    }
    if let Some(pos) = compact.find("trustproxy:") {
        let rest = &compact[pos + "trustproxy:".len()..];
        return !(rest.starts_with("false")
            || rest.starts_with("null")
            || rest.starts_with("undefined")
            || rest.starts_with("[]"));
    }
    false
}

pub fn audit_workspace(
    jail: &WorkspaceJail,
    target_path: &Path,
    rel_label: &str,
    max_files: usize,
    min_severity: &str,
    cancel: &AtomicBool,
) -> Result<AuditWorkspaceOutput, String> {
    let min_rank = match min_severity.trim().to_ascii_lowercase().as_str() {
        "high" => 0u8,
        "medium" => 1u8,
        "low" => 2u8,
        _ => return Err("min_severity must be 'high', 'medium', or 'low'".into()),
    };

    let cap_files = max_files.clamp(1, 5000);
    let mut files_scanned = 0usize;
    let mut total_bytes = 0u64;
    let mut dirs_visited = 0usize;
    let mut entries_visited = 0usize;
    let mut truncated = false;

    let mut high_findings: Vec<AuditFinding> = Vec::new();
    let mut med_findings: Vec<AuditFinding> = Vec::new();
    let mut low_findings: Vec<AuditFinding> = Vec::new();
    let mut total_high = 0usize;

    let mut push_finding = |f: AuditFinding, trunc: &mut bool| match f.severity {
        "high" => {
            total_high += 1;
            if high_findings.len() < MAX_AUDIT_HIGH_FINDINGS {
                high_findings.push(f);
            } else {
                *trunc = true;
            }
        }
        "medium" => {
            if med_findings.len() < MAX_AUDIT_MED_FINDINGS {
                med_findings.push(f);
            } else {
                *trunc = true;
            }
        }
        _ => {
            if low_findings.len() < MAX_AUDIT_LOW_FINDINGS {
                low_findings.push(f);
            } else {
                *trunc = true;
            }
        }
    };

    let mut direct_mw_sites: Vec<(String, usize)> = Vec::new();
    let mut has_guard_script_tag = false;
    let mut ps_ban_files: Vec<(String, String, usize)> = Vec::new();
    let mut vb_ban_files: BTreeSet<String> = BTreeSet::new();
    let mut has_reverse_proxy = false;
    let mut has_proxysnare_usage = false;
    let mut has_trust_proxy = false;
    let mut has_cluster_usage = false;
    let mut has_shared_secret = false;

    let mut stack: Vec<(std::path::PathBuf, usize)> = Vec::new();
    let mut files_to_scan: Vec<std::path::PathBuf> = Vec::new();
    if target_path.is_file() {
        files_to_scan.push(target_path.to_path_buf());
    } else {
        stack.push((target_path.to_path_buf(), 0));
        while let Some((dir, depth)) = stack.pop() {
            if cancel.load(Ordering::Acquire) {
                return Err("audit cancelled".into());
            }
            if dirs_visited >= MAX_AUDIT_DIRS || entries_visited >= MAX_AUDIT_ENTRIES {
                truncated = true;
                break;
            }
            let Ok(dmeta) = fs::symlink_metadata(&dir) else {
                truncated = true;
                continue;
            };
            if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
                continue;
            }
            dirs_visited += 1;
            let Ok(rd) = fs::read_dir(&dir) else {
                truncated = true;
                continue;
            };
            let is_workspace_root = dir == jail.root();
            let mut entries = Vec::new();
            for item in rd {
                if cancel.load(Ordering::Acquire) {
                    return Err("audit cancelled".into());
                }
                if entries_visited >= MAX_AUDIT_ENTRIES {
                    truncated = true;
                    break;
                }
                entries_visited += 1;
                match item {
                    Ok(ent) => entries.push(ent),
                    Err(_) => truncated = true,
                }
            }
            entries.sort_by_key(|e| e.file_name());
            let mut subdirs: Vec<std::path::PathBuf> = Vec::new();
            for ent in entries {
                let Ok(ft) = ent.file_type() else {
                    truncated = true;
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let p = ent.path();
                if ft.is_dir() {
                    if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                        if !is_skipped_audit_dir(name, is_workspace_root) {
                            if depth >= MAX_AUDIT_DEPTH
                                || dirs_visited + stack.len() + subdirs.len() >= MAX_AUDIT_DIRS
                            {
                                truncated = true;
                            } else {
                                subdirs.push(p);
                            }
                        }
                    }
                } else if ft.is_file() && is_scannable_ext(&p) {
                    if files_to_scan.len() >= cap_files {
                        truncated = true;
                        break;
                    }
                    files_to_scan.push(p);
                }
            }
            for sub in subdirs.into_iter().rev() {
                stack.push((sub, depth + 1));
            }
            if truncated
                && (files_to_scan.len() >= cap_files || entries_visited >= MAX_AUDIT_ENTRIES)
            {
                break;
            }
        }
    }

    for file_path in files_to_scan {
        if cancel.load(Ordering::Acquire) {
            return Err("audit cancelled".into());
        }
        let Ok((bytes, _)) = jail.read_regular_file_confined(&file_path, MAX_AUDIT_FILE_BYTES)
        else {
            truncated = true;
            continue;
        };
        if total_bytes.saturating_add(bytes.len() as u64) > MAX_AUDIT_TOTAL_BYTES {
            truncated = true;
            break;
        }
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        let Ok(text) = std::str::from_utf8(&bytes) else {
            truncated = true;
            continue;
        };
        files_scanned += 1;
        let rel = sanitize_untrusted_text(&jail.relative_posix(&file_path), 256);
        let fname_low = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        let is_pkg_json = fname_low == "package.json";
        let is_test_file = is_test_path(&rel);
        let is_yaml = matches!(
            file_path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("yml" | "yaml")
        );

        if !is_test_file && is_reverse_proxy_filename(&fname_low) {
            has_reverse_proxy = true;
        }

        let comment_style = comment_style_for_path(&file_path);
        let logical_lines = collect_logical_lines(text, is_yaml, comment_style);
        let file_mentions_ps = logical_lines.iter().any(|(_, t)| {
            let l = t.to_ascii_lowercase();
            l.contains("proxysnare")
                || l.contains("createproxysnare")
                || l.contains("createunified")
        });
        let file_mentions_vb = logical_lines
            .iter()
            .any(|(_, t)| t.to_ascii_lowercase().contains("veilbreak"));
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum BlockOwner {
            ProxySnare,
            VeilBreak,
        }
        let mut last_ps_ctx_line: Option<usize> = None;
        let mut active_owner: Option<BlockOwner> = None;

        for (ln, trimmed) in logical_lines {
            let low = trimmed.to_ascii_lowercase();
            let compact = normalize_compact_props(&low);

            if !is_test_file {
                let line_is_vb = line_has_vb_call(&low);
                let line_is_ps = line_has_ps_call(&low);
                if line_is_vb && !line_is_ps {
                    active_owner = Some(BlockOwner::VeilBreak);
                } else if line_is_ps && !line_is_vb {
                    active_owner = Some(BlockOwner::ProxySnare);
                }
                if line_is_ps || low.contains("proxysnare") {
                    has_proxysnare_usage = true;
                    last_ps_ctx_line = Some(ln);
                }
                if !is_pkg_json
                    && (low.contains("proxy_pass")
                        || low.contains("reverse_proxy")
                        || low.contains("nginx")
                        || low.contains("caddy")
                        || low.contains("traefik")
                        || low.contains("haproxy")
                        || low.contains("cloudflared"))
                {
                    has_reverse_proxy = true;
                }
                if low.contains("/guard.js") && low.contains("<script") {
                    has_guard_script_tag = true;
                }
                if low.contains("cluster.fork")
                    || (!is_pkg_json && contains_word_pm2(&low))
                    || line_has_multi_replica(&low)
                {
                    has_cluster_usage = true;
                }
                if low.contains("proxysnare_secret")
                    || low.contains("signingkeypair")
                    || low.contains("--secret-file")
                {
                    has_shared_secret = true;
                }
                if line_has_effective_trust_proxy(&low, &compact) {
                    has_trust_proxy = true;
                }
            }

            // PS001: mode off/monitor/observe in non-test ProxySnare config (scoped to nearby ProxySnare context)
            let in_ps_ctx = low.contains("proxysnare")
                || last_ps_ctx_line.is_some_and(|l| ln.saturating_sub(l) <= 15);
            if !is_test_file && in_ps_ctx && line_has_non_enforcing_mode(&low, &compact) {
                push_finding(
                    AuditFinding {
                        rule: "PS001",
                        severity: "high",
                        file: rel.clone(),
                        line: Some(ln),
                        message:
                            "ProxySnare is configured in non-enforcing mode (off/monitor/observe).",
                        remediation:
                            "Switch production deployments to --mode balanced or --mode strict.",
                    },
                    &mut truncated,
                );
            }

            // PS002: --secret on ProxySnare CLI argv or hardcoded string literal at standalone `secret:` value position
            if !is_test_file
                && ((low.contains("proxysnare")
                    && (low.contains("--secret ") || low.contains("--secret=")))
                    || (in_ps_ctx && has_hardcoded_secret_prop(&compact)))
            {
                push_finding(
                    AuditFinding {
                        rule: "PS002",
                        severity: "high",
                        file: rel.clone(),
                        line: Some(ln),
                        message: "ProxySnare HMAC secret appears on CLI argv (--secret) or as a hardcoded literal.",
                        remediation: "Supply a >=32-byte secret via PROXYSNARE_SECRET env var or --secret-file (mode 0600).",
                    },
                    &mut truncated,
                );
            }

            // PS003: Wildcard trustProxy (including Express app.set('trust proxy', true), gated so nginx/firewall don't FP)
            let has_trust_ctx = low.contains("trustproxy")
                || compact.contains("trustproxy:")
                || low.contains("--trust-proxy")
                || (file_mentions_ps && low.contains("trust proxy"));
            if !is_test_file
                && (compact.contains("trustproxy:true")
                    || compact.contains("trustproxy:\"*\"")
                    || compact.contains("trustproxy:'*'")
                    || low.contains("--trust-proxy *")
                    || low.contains("--trust-proxy=*")
                    || (file_mentions_ps
                        && (compact.contains("trustproxy',true")
                            || compact.contains("trustproxy\",true")))
                    || (has_trust_ctx && (low.contains("0.0.0.0/0") || low.contains("::/0"))))
            {
                push_finding(
                    AuditFinding {
                        rule: "PS003",
                        severity: "high",
                        file: rel.clone(),
                        line: Some(ln),
                        message: "Wildcard proxy trust lets attackers spoof X-Forwarded-For and evade IP bans.",
                        remediation: "Set explicit reverse-proxy IP/CIDR allowlists (e.g. --trust-proxy 127.0.0.1,10.0.0.0/8).",
                    },
                    &mut truncated,
                );
            }

            // PS004 tracker: --ban-file / persistPath / banStorePath collisions between proxysnare and veilbreak
            if !is_test_file {
                let ban_path = extract_flag_value(&trimmed, "--ban-file")
                    .or_else(|| extract_js_string_prop(&trimmed, "persistPath"))
                    .or_else(|| extract_js_string_prop(&trimmed, "banStorePath"));
                if let Some(bf) = ban_path {
                    let owner = if line_has_vb_call(&low) && !line_has_ps_call(&low) {
                        Some(BlockOwner::VeilBreak)
                    } else if line_has_ps_call(&low) && !line_has_vb_call(&low) {
                        Some(BlockOwner::ProxySnare)
                    } else if active_owner.is_some() {
                        active_owner
                    } else if file_mentions_vb && !file_mentions_ps {
                        Some(BlockOwner::VeilBreak)
                    } else if file_mentions_ps && !file_mentions_vb {
                        Some(BlockOwner::ProxySnare)
                    } else {
                        None
                    };
                    match owner {
                        Some(BlockOwner::VeilBreak) if vb_ban_files.len() < MAX_TRACKED_SITES => {
                            vb_ban_files.insert(bf);
                        }
                        Some(BlockOwner::ProxySnare) if ps_ban_files.len() < MAX_TRACKED_SITES => {
                            ps_ban_files.push((bf, rel.clone(), ln));
                        }
                        _ => {}
                    }
                }
            }

            // PS005: ALLOW_PLAYWRIGHT dev bypass outside tests
            if !is_test_file && trimmed.contains("ALLOW_PLAYWRIGHT") {
                push_finding(
                    AuditFinding {
                        rule: "PS005",
                        severity: "high",
                        file: rel.clone(),
                        line: Some(ln),
                        message: "ALLOW_PLAYWRIGHT dev bypass reference detected in non-test code.",
                        remediation: "Remove all Playwright/headless bypass flags from production code and configs.",
                    },
                    &mut truncated,
                );
            }

            // PS006 tracker: direct middleware usage
            if !is_test_file
                && direct_mw_sites.len() < MAX_TRACKED_SITES
                && (trimmed.contains("createProxySnareMiddleware")
                    || trimmed.contains("createUnifiedMiddleware"))
            {
                direct_mw_sites.push((rel.clone(), ln));
            }

            // PS007: proxysnare protect missing --stealth or --no-debug-headers
            let is_ps_protect = low.contains("proxysnare")
                && (low.contains(" protect ") || low.ends_with(" protect"));
            if !is_test_file
                && is_ps_protect
                && (!low.contains("--stealth") || !low.contains("--no-debug-headers"))
            {
                push_finding(
                    AuditFinding {
                        rule: "PS007",
                        severity: "medium",
                        file: rel.clone(),
                        line: Some(ln),
                        message: "Production `proxysnare protect` command is missing --stealth or --no-debug-headers.",
                        remediation: "Add `--stealth --no-debug-headers` to hide debug score headers and client markers.",
                    },
                    &mut truncated,
                );
            }
        }
    }

    for (bf, file, ln) in ps_ban_files {
        if vb_ban_files.contains(&bf) {
            push_finding(
                AuditFinding {
                    rule: "PS004",
                    severity: "high",
                    file,
                    line: Some(ln),
                    message: "ProxySnare and VeilBreak share the same --ban-file path, causing atomic-rename clobbering.",
                    remediation: "Assign distinct paths (e.g. proxysnare-bans.json and veilbreak-bans.json).",
                },
                &mut truncated,
            );
        }
    }

    if !direct_mw_sites.is_empty() && !has_guard_script_tag {
        for (file, ln) in direct_mw_sites.into_iter().take(5) {
            push_finding(
                AuditFinding {
                    rule: "PS006",
                    severity: "medium",
                    file,
                    line: Some(ln),
                    message: "Direct ProxySnare middleware detected without a <script src=\"/__proxysnare/guard.js\"> tag.",
                    remediation: "Direct middleware does not auto-inject HTML; include `<script src=\"/__proxysnare/guard.js\"></script>`.",
                },
                &mut truncated,
            );
        }
    }

    if has_proxysnare_usage && has_reverse_proxy && !has_trust_proxy {
        push_finding(
            AuditFinding {
                rule: "PS008",
                severity: "medium",
                file: sanitize_untrusted_text(rel_label, 128),
                line: None,
                message: "Reverse proxy config detected alongside ProxySnare without explicit trustProxy allowlists.",
                remediation: "Pass explicit reverse-proxy CIDRs via `--trust-proxy 127.0.0.1,10.0.0.0/8`.",
            },
            &mut truncated,
        );
    }

    if has_proxysnare_usage && has_cluster_usage && !has_shared_secret {
        push_finding(
            AuditFinding {
                rule: "PS009",
                severity: "low",
                file: sanitize_untrusted_text(rel_label, 128),
                line: None,
                message: "Multi-worker/replica deployment detected without a shared PROXYSNARE_SECRET, --secret-file, or signingKeyPair.",
                remediation: "Set identical PROXYSNARE_SECRET or --secret-file across all workers and attach a shared session store.",
            },
            &mut truncated,
        );
    }

    let mut findings = high_findings;
    findings.extend(med_findings);
    findings.extend(low_findings);
    findings.sort_by(|a, b| {
        severity_rank(a.severity)
            .cmp(&severity_rank(b.severity))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.unwrap_or(0).cmp(&b.line.unwrap_or(0)))
            .then_with(|| a.rule.cmp(b.rule))
    });

    let filtered: Vec<AuditFinding> = findings
        .into_iter()
        .filter(|f| severity_rank(f.severity) <= min_rank)
        .collect();
    let mut high = 0usize;
    let mut medium = 0usize;
    let mut low = 0usize;
    for f in &filtered {
        match f.severity {
            "high" => high += 1,
            "medium" => medium += 1,
            _ => low += 1,
        }
    }
    let total_findings = filtered.len();
    let capped: Vec<AuditFinding> = filtered.into_iter().take(100).collect();
    if total_findings > capped.len() {
        truncated = true;
    }

    Ok(AuditWorkspaceOutput {
        ok: total_high == 0,
        root_rel: sanitize_untrusted_text(rel_label, 128),
        files_scanned,
        total_findings,
        truncated,
        counts: AuditCounts { high, medium, low },
        findings: capped,
    })
}
