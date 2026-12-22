#![forbid(unsafe_code)]

use std::env;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use proxysnare_mcp::{serve_stdio, McpConfig, VERSION};

fn print_help() {
    let _ = writeln!(
        io::stderr(),
        "proxysnare-mcp v{VERSION} — High-performance read-only Rust MCP server for ProxySnare\n\
\n\
Usage:\n\
  proxysnare-mcp [--root <DIR>] [--allow-ban-file <PATH>] [--max-concurrent <N>] [--timeout-ms <MS>]\n\
\n\
Options:\n\
  --root <DIR>              Workspace root jail (default: ., env: PS_MCP_ROOT)\n\
  --allow-ban-file <PATH>   Startup-pinned absolute bans.json path outside --root (repeatable)\n\
  --max-concurrent <N>      Concurrent tool workers (1..=8, default: 4)\n\
  --timeout-ms <MS>         Per-tool timeout in ms (1000..=300000, default: 30000)\n\
  -V, --version             Print version and exit\n\
  -h, --help                Print help to stderr and exit"
    );
}

fn take_next_os(args: &[OsString], i: &mut usize, flag: &str) -> Result<OsString, String> {
    *i += 1;
    let Some(val) = args.get(*i) else {
        return Err(format!("missing value for {flag}"));
    };
    if let Some(s) = val.to_str() {
        if s.starts_with('-') {
            return Err(format!(
                "missing value for {flag} (got flag '{s}'; use {flag}=<VALUE> for paths starting with '-')"
            ));
        }
    }
    Ok(val.clone())
}

fn parse_u64_flag(raw: &str, flag: &str) -> Result<u64, (u8, String)> {
    raw.parse::<u64>().map_err(|_| {
        (
            2,
            format!("invalid {flag} value (expected positive integer)"),
        )
    })
}

fn parse_usize_flag(raw: &str, flag: &str) -> Result<usize, (u8, String)> {
    raw.parse::<usize>().map_err(|_| {
        (
            2,
            format!("invalid {flag} value (expected positive integer)"),
        )
    })
}

fn split_inline_flag(arg: &OsString) -> Option<(String, OsString)> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let bytes = arg.as_bytes();
        let eq = bytes.iter().position(|&b| b == b'=')?;
        let flag = std::str::from_utf8(&bytes[..eq]).ok()?.to_string();
        let val = OsString::from_vec(bytes[eq + 1..].to_vec());
        Some((flag, val))
    }
    #[cfg(not(unix))]
    {
        let s = arg.to_str()?;
        let (flag, val) = s.split_once('=')?;
        Some((flag.to_string(), OsString::from(val)))
    }
}

fn parse_cli() -> Result<Option<McpConfig>, (u8, String)> {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let mut cfg = McpConfig::default();
    if let Some(env_root) = env::var_os("PS_MCP_ROOT") {
        if !env_root.to_string_lossy().trim().is_empty() {
            cfg.root = PathBuf::from(env_root);
        }
    }

    let mut i = 0usize;
    while i < args.len() {
        if let Some((flag, inline_val)) = split_inline_flag(&args[i]) {
            match flag.as_str() {
                "--root" => {
                    if inline_val.is_empty() {
                        return Err((2, "missing value for --root".into()));
                    }
                    cfg.root = PathBuf::from(inline_val);
                }
                "--allow-ban-file" => {
                    if inline_val.is_empty() {
                        return Err((2, "missing value for --allow-ban-file".into()));
                    }
                    cfg.allow_ban_files.push(PathBuf::from(inline_val));
                }
                "--max-concurrent" => {
                    if inline_val.is_empty() {
                        return Err((2, "missing value for --max-concurrent".into()));
                    }
                    let s = inline_val
                        .to_str()
                        .ok_or_else(|| (2, "invalid UTF-8 for --max-concurrent".into()))?;
                    cfg.max_concurrent = parse_usize_flag(s, "--max-concurrent")?;
                }
                "--timeout-ms" => {
                    if inline_val.is_empty() {
                        return Err((2, "missing value for --timeout-ms".into()));
                    }
                    let s = inline_val
                        .to_str()
                        .ok_or_else(|| (2, "invalid UTF-8 for --timeout-ms".into()))?;
                    cfg.timeout_ms = parse_u64_flag(s, "--timeout-ms")?;
                }
                _ => {
                    return Err((2, format!("unknown argument '{flag}' (use --help)")));
                }
            }
            i += 1;
            continue;
        }
        let Some(arg_str) = args[i].to_str() else {
            return Err((2, "non-UTF-8 CLI flag is not supported".into()));
        };

        match arg_str {
            "-h" | "--help" => {
                print_help();
                return Ok(None);
            }
            "-V" | "--version" => {
                let _ = writeln!(io::stdout(), "proxysnare-mcp {VERSION}");
                return Ok(None);
            }
            "--root" => {
                let v = take_next_os(&args, &mut i, "--root").map_err(|e| (2, e))?;
                cfg.root = PathBuf::from(v);
            }
            "--allow-ban-file" => {
                let v = take_next_os(&args, &mut i, "--allow-ban-file").map_err(|e| (2, e))?;
                cfg.allow_ban_files.push(PathBuf::from(v));
            }
            "--max-concurrent" => {
                let v = take_next_os(&args, &mut i, "--max-concurrent").map_err(|e| (2, e))?;
                let s = v
                    .to_str()
                    .ok_or_else(|| (2, "invalid UTF-8 for --max-concurrent".into()))?;
                cfg.max_concurrent = parse_usize_flag(s, "--max-concurrent")?;
            }
            "--timeout-ms" => {
                let v = take_next_os(&args, &mut i, "--timeout-ms").map_err(|e| (2, e))?;
                let s = v
                    .to_str()
                    .ok_or_else(|| (2, "invalid UTF-8 for --timeout-ms".into()))?;
                cfg.timeout_ms = parse_u64_flag(s, "--timeout-ms")?;
            }
            other => {
                return Err((2, format!("unknown argument '{other}' (use --help)")));
            }
        }
        i += 1;
    }

    Ok(Some(cfg))
}

fn main() -> ExitCode {
    let cfg = match parse_cli() {
        Ok(Some(c)) => c,
        Ok(None) => return ExitCode::SUCCESS,
        Err((code, msg)) => {
            let _ = writeln!(io::stderr(), "proxysnare-mcp: {msg}");
            return ExitCode::from(code);
        }
    };
    match serve_stdio(cfg) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "proxysnare-mcp: {msg}");
            ExitCode::from(1)
        }
    }
}
