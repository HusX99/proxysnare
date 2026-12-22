//! Untrusted-text sanitization, no-echo secret rejection, cloud IMDS rejection,
//! and strict HTML/CLI/path validation for `proxysnare-mcp`.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Strip ANSI CSI/OSC/DCS/SOS/PM/APC escape sequences, C0/C1 controls, Unicode bidi overrides,
/// BOM, zero-width/invisible formatters, variation selectors, and Unicode tag characters.
pub fn sanitize_untrusted_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    let mut chars = raw.chars().peekable();
    let mut written = 0usize;

    while let Some(ch) = chars.next() {
        if written >= max_chars {
            break;
        }
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for c in chars.by_ref() {
                        if c == '\x07' || c == '\u{009C}' || (prev_esc && c == '\\') {
                            break;
                        }
                        prev_esc = c == '\x1b';
                    }
                }
                Some('P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for c in chars.by_ref() {
                        if c == '\u{009C}' || (prev_esc && c == '\\') {
                            break;
                        }
                        prev_esc = c == '\x1b';
                    }
                }
                Some(c) if (' '..='/').contains(&c) => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if !(' '..='/').contains(&next) {
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if ch == '\u{009B}' {
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
            continue;
        }
        if matches!(
            ch,
            '\u{009D}' | '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}'
        ) {
            let mut prev_esc = false;
            for c in chars.by_ref() {
                if c == '\x07' || c == '\u{009C}' || (prev_esc && c == '\\') {
                    break;
                }
                prev_esc = c == '\x1b';
            }
            continue;
        }
        if is_disallowed_char(ch) {
            if matches!(ch, '\n' | '\r' | '\t' | '\u{2028}' | '\u{2029}')
                && !out.ends_with(' ')
                && !out.is_empty()
            {
                out.push(' ');
                written += 1;
            }
            continue;
        }
        out.push(ch);
        written += 1;
    }

    out.trim().to_string()
}

pub fn is_disallowed_char(ch: char) -> bool {
    let cp = ch as u32;
    ch.is_control()
        || matches!(
            cp,
            0x00AD | 0x034F | 0x061C | 0x180E | 0x2028 | 0x2029 | 0xFEFF
        )
        || (0x115F..=0x1160).contains(&cp)
        || (0x17B4..=0x17B5).contains(&cp)
        || (0x200B..=0x200F).contains(&cp)
        || (0x202A..=0x202E).contains(&cp)
        || (0x2060..=0x2064).contains(&cp)
        || (0x2066..=0x206F).contains(&cp)
        || (0xFE00..=0xFE0F).contains(&cp)
        || (0xFFF9..=0xFFFB).contains(&cp)
        || (0xE0000..=0xE007F).contains(&cp)
        || (0xE0100..=0xE01EF).contains(&cp)
}

fn has_common_file_extension(s: &str) -> bool {
    let Some((_, ext)) = s.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "json"
            | "jsonl"
            | "key"
            | "vsp3"
            | "vsp2"
            | "vsweb"
            | "html"
            | "htm"
            | "css"
            | "js"
            | "mjs"
            | "cjs"
            | "ts"
            | "tsx"
            | "jsx"
            | "vue"
            | "svelte"
            | "astro"
            | "ejs"
            | "hbs"
            | "txt"
            | "md"
            | "png"
            | "jpg"
            | "jpeg"
            | "webp"
            | "svg"
            | "toml"
            | "yaml"
            | "yml"
            | "xml"
            | "log"
            | "pem"
            | "sh"
            | "conf"
            | "env"
    )
}

fn contains_aws_key_id(s: &str) -> bool {
    for prefix in ["AKIA", "ASIA"] {
        for (pos, _) in s.match_indices(prefix) {
            let tail = &s[pos + 4..];
            if tail.len() >= 16
                && tail
                    .bytes()
                    .take(16)
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return true;
            }
        }
    }
    false
}

fn looks_like_jwt(s: &str) -> bool {
    if !s.starts_with("eyJ") || s.len() < 40 {
        return false;
    }
    let mut parts = s.split('.');
    let (Some(h), Some(p), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    !h.is_empty()
        && !p.is_empty()
        && !sig.is_empty()
        && [h, p, sig].iter().all(|seg| {
            seg.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

fn looks_like_inline_secret_assignment(s: &str) -> bool {
    if let Some((lhs, rhs)) = s.split_once('=') {
        let lhs_u = lhs.trim().to_ascii_uppercase();
        let rhs_t = rhs.trim().trim_matches(|c| c == '"' || c == '\'');
        if rhs_t.len() >= 16
            && (lhs_u.ends_with("_KEY")
                || lhs_u.ends_with("_SECRET")
                || lhs_u.ends_with("_TOKEN")
                || lhs_u == "KEY"
                || lhs_u == "SECRET"
                || lhs_u == "TOKEN")
        {
            return true;
        }
    }
    s.contains("\"d\":") || s.contains("\"d\" :")
}

/// Detect raw cryptographic secrets, PEM blocks, JWTs, JWK private scalars, or env secret assignments.
/// Callers MUST NEVER echo the rejected string back to MCP output or logs.
pub fn looks_like_raw_secret(raw: &str) -> bool {
    let mut trimmed = raw.trim();
    let mut had_auth_scheme = false;
    if trimmed.len() >= 7 && trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"bearer ") {
        trimmed = trimmed[7..].trim();
        had_auth_scheme = true;
    } else if trimmed.len() >= 6 && trimmed.as_bytes()[..6].eq_ignore_ascii_case(b"basic ") {
        trimmed = trimmed[6..].trim();
        had_auth_scheme = true;
    }
    if trimmed.is_empty() {
        return false;
    }
    if had_auth_scheme && trimmed.len() >= 8 && !trimmed.contains(char::is_whitespace) {
        return true;
    }
    if trimmed.contains("-----BEGIN ")
        || trimmed.starts_with("github_pat_")
        || trimmed.starts_with("ghp_")
        || trimmed.starts_with("gho_")
        || trimmed.starts_with("ghs_")
        || trimmed.starts_with("ghu_")
        || trimmed.starts_with("ghr_")
        || trimmed.starts_with("sk_live_")
        || trimmed.starts_with("rk_live_")
        || trimmed.starts_with("sk-proj-")
        || trimmed.starts_with("sk-ant-")
        || contains_aws_key_id(trimmed)
        || looks_like_jwt(trimmed)
        || looks_like_inline_secret_assignment(trimmed)
    {
        return true;
    }

    let hex_cand = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex_cand.len() >= 32
        && hex_cand.len().is_multiple_of(2)
        && hex_cand.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return true;
    }

    if trimmed.len() >= 40
        && !trimmed.starts_with('/')
        && !trimmed.starts_with("./")
        && !trimmed.starts_with("../")
        && !trimmed.starts_with('~')
        && !trimmed.contains('\\')
        && !trimmed.contains(':')
        && !has_common_file_extension(trimmed)
    {
        let has_slash = trimmed.contains('/');
        let has_upper = trimmed.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = trimmed.bytes().any(|b| b.is_ascii_lowercase());
        let has_digit = trimmed.bytes().any(|b| b.is_ascii_digit());
        let has_b64_sym = trimmed.bytes().any(|b| matches!(b, b'+' | b'='));
        if has_slash {
            let valid_b64 = trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
            let slash_count = trimmed.bytes().filter(|&b| b == b'/').count();
            let mut total_upper = 0usize;
            let mut total_lower = 0usize;
            let mut total_digit = 0usize;
            let mut non_slash_len = 0usize;
            for b in trimmed.bytes() {
                if b == b'/' {
                    continue;
                }
                non_slash_len += 1;
                if b.is_ascii_uppercase() {
                    total_upper += 1;
                } else if b.is_ascii_lowercase() {
                    total_lower += 1;
                } else if b.is_ascii_digit() {
                    total_digit += 1;
                }
            }
            let has_dense_b64_seg = trimmed.split('/').any(|seg| {
                seg.len() >= 20
                    && seg.bytes().any(|b| b.is_ascii_uppercase())
                    && seg.bytes().any(|b| b.is_ascii_lowercase())
                    && seg.bytes().any(|b| b.is_ascii_digit())
            });
            let high_b64_density = has_dense_b64_seg
                && total_upper >= 4
                && total_lower >= 4
                && total_digit >= 4
                && (total_upper + total_digit) * 3 >= non_slash_len;
            if valid_b64
                && slash_count <= 6
                && (trimmed.ends_with('=') || has_b64_sym || high_b64_density)
            {
                return true;
            }
        } else {
            let valid_b64url = trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'=' | b'-' | b'_'));
            let has_b64url_sym = trimmed.bytes().any(|b| matches!(b, b'-' | b'_'));
            let mut digit_runs = 0usize;
            let mut in_digit = false;
            for b in trimmed.bytes() {
                if b.is_ascii_digit() {
                    if !in_digit {
                        digit_runs += 1;
                        in_digit = true;
                    }
                } else {
                    in_digit = false;
                }
            }
            if valid_b64url
                && has_upper
                && has_lower
                && (has_b64_sym || (has_digit && (has_b64url_sym || digit_runs >= 2)))
            {
                return true;
            }
        }
    }

    false
}

/// Detect unexpanded IDE/shell template placeholders (`${workspaceFolder}`, `$PWD`, `$HOME`, `~/`).
pub fn contains_unexpanded_template(raw: &str) -> bool {
    if raw.contains("${") && raw.contains('}') {
        return true;
    }
    matches!(raw, "$PWD" | "$HOME" | "$WORKSPACE" | "~")
        || raw.starts_with("$PWD/")
        || raw.starts_with("$PWD\\")
        || raw.starts_with("$HOME/")
        || raw.starts_with("$HOME\\")
        || raw.starts_with("$WORKSPACE/")
        || raw.starts_with("$WORKSPACE\\")
        || raw.starts_with("~/")
        || raw.starts_with("~\\")
}

/// Escape HTML attribute characters `& " ' < >`.
pub fn escape_html_attr(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c if is_disallowed_char(c) => {}
            c => out.push(c),
        }
    }
    out
}

/// Strict POSIX shell single-quoting after rejecting control characters.
pub fn shell_quote_strict(raw: &str) -> Result<String, &'static str> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("argument contains disallowed control bytes");
    }
    if !raw.is_empty()
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./:@=,-".contains(&b))
    {
        Ok(raw.to_string())
    } else {
        Ok(format!("'{}'", raw.replace('\'', "'\\''")))
    }
}

/// Validate a root-relative route prefix such as `/__proxysnare`.
pub fn validate_base_path(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.len() < 2 || s.len() > 128 || !s.starts_with('/') || s.starts_with("//") {
        return Err("base_path must start with single '/' and be 2..=128 chars".into());
    }
    if s.contains("..") || s.contains("//") {
        return Err("base_path must not contain '..' or '//'".into());
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'~' | b'-'))
    {
        return Err("base_path contains disallowed characters".into());
    }
    Ok(s.trim_end_matches('/').to_string())
}

/// Validate an individual protected path prefix (e.g. `/api`, `/v1`, or exact `*`).
/// Rejects glob wildcards like `/v1/*` because live ProxySnare treats them as literal paths.
pub fn validate_protected_path(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s == "*" {
        return Ok("*".into());
    }
    if s.is_empty() || s.len() > 128 || !s.starts_with('/') || s.starts_with("//") {
        return Err("protected path must be '*' or start with single '/' (1..=128 chars)".into());
    }
    if s.contains('*') {
        return Err(
            "glob patterns such as '/v1/*' are treated as literal paths by ProxySnare; pass prefix '/v1' or exact '*' instead"
                .into(),
        );
    }
    if s.contains("..") || s.contains("//") {
        return Err("protected path must not contain '..' or '//'".into());
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'~' | b'-'))
    {
        return Err("protected path contains disallowed characters".into());
    }
    Ok(s.to_string())
}

/// Validate a `--ban-file` path parameter for CLI/Express snippet generation.
pub fn validate_ban_file_arg(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 512 {
        return Err("ban_file must be 1..=512 characters".into());
    }
    if looks_like_raw_secret(s) {
        return Err("Refusing raw cryptographic key or secret material in ban_file.".into());
    }
    if s.starts_with('-')
        || s.contains("..")
        || s.bytes().any(|b| {
            !(0x20..=0x7e).contains(&b)
                || matches!(
                    b,
                    b'<' | b'>' | b'"' | b'\'' | b'`' | b';' | b'|' | b'&' | b'$'
                )
        })
    {
        return Err(
            "ban_file must be printable ASCII without leading '-', '..', or shell/HTML metacharacters"
                .into(),
        );
    }
    Ok(s.to_string())
}

fn parse_non_standard_ipv4_numeric(host: &str) -> Option<Ipv4Addr> {
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b'x' | b'X'))
    {
        return None;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let parse_part = |p: &str| -> Option<u32> {
        if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            if hex.is_empty() {
                return Some(0);
            }
            u32::from_str_radix(hex, 16).ok()
        } else if p.len() > 1 && p.starts_with('0') {
            u32::from_str_radix(&p[1..], 8).ok()
        } else {
            p.parse::<u32>().ok()
        }
    };
    let nums: Option<Vec<u32>> = parts.iter().map(|p| parse_part(p)).collect();
    let nums = nums?;
    let val = match nums.as_slice() {
        [a] => *a,
        [a, b] if *a <= 0xff && *b <= 0x00ff_ffff => (a << 24) | b,
        [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => (a << 24) | (b << 16) | c,
        [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
            (a << 24) | (b << 16) | (c << 8) | d
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(val))
}

fn is_forbidden_ipv4_imds_or_link_local(v4: Ipv4Addr) -> bool {
    v4.is_link_local() // 169.254.0.0/16 (AWS/GCP/Azure IMDS)
        || v4 == Ipv4Addr::new(100, 100, 100, 200) // Alibaba Cloud IMDS
        || v4 == Ipv4Addr::new(192, 0, 0, 192) // Oracle Cloud IMDS
}

fn extract_embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let s = v6.segments();
    let v4_from_tail = || {
        Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        )
    };
    if s[0..6] == [0, 0, 0, 0, 0xffff, 0] {
        return Some(v4_from_tail());
    }
    if s[0..6] == [0, 0, 0, 0, 0, 0] && (s[6] != 0 || s[7] > 1) {
        return Some(v4_from_tail());
    }
    if (s[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0]) || (s[0..3] == [0x0064, 0xff9b, 0x0001]) {
        return Some(v4_from_tail());
    }
    None
}

fn is_cloud_imds_or_link_local(host: &str) -> bool {
    let low = host.trim_end_matches('.').to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "metadata.google.internal"
            | "metadata.goog"
            | "metadata"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) || low.ends_with(".google.internal")
    {
        return true;
    }
    let parsed_ip = low
        .parse::<IpAddr>()
        .ok()
        .or_else(|| parse_non_standard_ipv4_numeric(&low).map(IpAddr::V4));
    if let Some(ip) = parsed_ip {
        return match ip {
            IpAddr::V4(v4) => is_forbidden_ipv4_imds_or_link_local(v4),
            IpAddr::V6(v6) => {
                if let Some(v4) = extract_embedded_ipv4(v6) {
                    if is_forbidden_ipv4_imds_or_link_local(v4) {
                        return true;
                    }
                }
                let s = v6.segments();
                (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                    || s == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] // AWS EC2 IPv6 IMDS
            }
        };
    }
    false
}

/// Validate an HTTP(S) target origin URL strictly, rejecting credentials, control/non-ASCII chars,
/// query/fragment parameters, percent-encoded/zone-ID hosts, malformed ports, and cloud IMDS / link-local destinations.
pub fn validate_target_url(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if looks_like_raw_secret(s) {
        return Err("refusing raw secret or credential material in target URL".into());
    }
    if s.is_empty()
        || s.len() > 512
        || s.bytes().any(|b| {
            !(0x21..=0x7e).contains(&b)
                || matches!(
                    b,
                    b'<' | b'>' | b'"' | b'\'' | b'`' | b';' | b'|' | b'&' | b'$' | b'\\'
                )
        })
    {
        return Err("target URL contains invalid or unsafe characters".into());
    }
    let rest = s
        .strip_prefix("http://")
        .or_else(|| s.strip_prefix("https://"))
        .ok_or_else(|| "target must start with http:// or https://".to_string())?;
    if rest.contains(['?', '#']) {
        return Err("target must be a base origin URL without query string or fragment".into());
    }
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err("target must specify a valid host without embedded credentials".into());
    }
    let (host_part, port_part) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((h, tail)) = after_open.split_once(']') else {
            return Err("target URL has malformed IPv6 bracket authority".into());
        };
        if h.parse::<Ipv6Addr>().is_err() {
            return Err(
                "target URL bracketed host must be a valid IPv6 address without zone IDs".into(),
            );
        }
        let port = if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else if tail.is_empty() {
            None
        } else {
            return Err("target URL has invalid trailing authority bytes".into());
        };
        (h, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err("IPv6 hosts in target URL must be enclosed in brackets [...]".into());
        }
        (h, Some(p))
    } else {
        (authority, None)
    };
    if host_part.is_empty() {
        return Err("target host cannot be empty".into());
    }
    if !authority.starts_with('[')
        && !host_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(
            "target host must contain only ASCII letters, digits, dots, or hyphens (no percent-encoding)"
                .into(),
        );
    }
    if let Some(p) = port_part {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err("target URL port must be an integer between 1 and 65535".into());
        }
        let port: u16 = p
            .parse()
            .map_err(|_| "target URL port must be an integer between 1 and 65535".to_string())?;
        if port == 0 {
            return Err("target URL port must be non-zero".into());
        }
    }
    if is_cloud_imds_or_link_local(host_part) {
        return Err(
            "refusing link-local or cloud metadata (IMDS) target address (169.254.0.0/16, fe80::/10, fd00:ec2::254, 100.100.100.200, metadata.google.internal)"
                .into(),
        );
    }
    Ok(s.to_string())
}
