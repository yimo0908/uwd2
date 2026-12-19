use std::io::Read;
use std::time::Duration;

/// Microsoft moved the public symbol store to HTTPS / Azure Blob storage.
/// Starting from plain HTTP only adds a cross-protocol redirect hop, which is
/// exactly where a stalled connection used to leave us hanging forever.
const SYMBOL_SERVER: &str = "https://msdl.microsoft.com/download/symbols";
const SYMBOL_HOST: &str = "msdl.microsoft.com";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A dead local proxy should fail fast and hand over to the direct connection.
const PROXY_TIMEOUT: Duration = Duration::from_secs(25);
const DIRECT_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_PDB_SIZE: usize = 64 * 1024 * 1024;

pub fn build_url(guid: String) -> String {
    format!("{SYMBOL_SERVER}/shell32.pdb/{guid}/shell32.pdb")
}

fn build_agent(proxy: Option<ureq::Proxy>, total: Duration) -> ureq::Agent {
    let mut builder = ureq::builder()
        .timeout_connect(CONNECT_TIMEOUT)
        // `timeout` bounds the whole request, including body streaming, and
        // takes precedence over the per-read/per-write timeouts.
        .timeout(total)
        .timeout_read(total)
        .timeout_write(total);
    if let Some(proxy) = proxy {
        builder = builder.proxy(proxy);
    }
    builder.build()
}

fn first_env(names: &[&str]) -> Option<String> {
    for name in names {
        if let Ok(value) = std::env::var(name) {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// Honor NO_PROXY so a configured proxy is not used for hosts explicitly
/// excluded from it.
fn host_bypasses_proxy(host: &str) -> bool {
    let Some(list) = first_env(&["NO_PROXY", "no_proxy"]) else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    list.split(',').any(|entry| {
        let entry = entry.trim().trim_start_matches('.').to_ascii_lowercase();
        if entry.is_empty() {
            return false;
        }
        if entry == "*" {
            return true;
        }
        host == entry || host.ends_with(&format!(".{entry}"))
    })
}

/// Normalize the many proxy spellings (env vars and Windows Internet Settings)
/// into a `<protocol>://host:port` string that `ureq::Proxy::new` accepts.
fn normalize_proxy(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }

    let selected = if raw.contains('=') {
        // Windows form: "http=127.0.0.1:7890;https=127.0.0.1:7890"
        raw.split(';')
            .find_map(|entry| {
                let (key, value) = entry.split_once('=')?;
                if key.trim().eq_ignore_ascii_case("https") {
                    Some(value.trim())
                } else {
                    None
                }
            })
            .or_else(|| {
                raw.split(';').find_map(|entry| {
                    let (key, value) = entry.split_once('=')?;
                    if key.trim().eq_ignore_ascii_case("http") {
                        Some(value.trim())
                    } else {
                        None
                    }
                })
            })?
    } else {
        raw
    };

    if selected.is_empty() {
        return None;
    }
    if selected.contains("://") {
        Some(selected.to_string())
    } else {
        Some(format!("http://{selected}"))
    }
}

fn reg_query(value: &str) -> Option<String> {
    let output = std::process::Command::new("reg")
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            "/v",
            value,
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Read the Windows system proxy (set by most local proxy clients at boot).
fn windows_system_proxy() -> Option<String> {
    let enable = reg_query("ProxyEnable")?;
    let enabled = enable.lines().any(|line| {
        let mut parts = line.split_whitespace();
        while let Some(part) = parts.next() {
            if part == "REG_DWORD" {
                return parts.next().map_or(false, |v| v == "0x1" || v == "1");
            }
        }
        false
    });
    if !enabled {
        return None;
    }

    let server = reg_query("ProxyServer")?;
    let raw = server.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        while let Some(part) = parts.next() {
            if part == "REG_SZ" {
                return parts.next().map(|v| v.to_string());
            }
        }
        None
    })?;
    normalize_proxy(&raw)
}

/// Environment variables first, then the Windows system proxy setting.
fn detect_proxy() -> Option<String> {
    if let Some(value) = first_env(&[
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ]) {
        if let Some(normalized) = normalize_proxy(&value) {
            return Some(normalized);
        }
    }
    windows_system_proxy()
}

fn fetch_once(agent: &ureq::Agent, url: &str) -> Result<Option<Vec<u8>>, String> {
    let resp = match agent.get(url).call() {
        Ok(resp) => resp,
        Err(ureq::Error::Status(404, _)) => return Ok(None),
        Err(ureq::Error::Status(code, _)) => {
            return Err(format!("symbol server returned HTTP {code}"));
        }
        Err(err) => return Err(err.to_string()),
    };

    let declared_len = resp
        .header("Content-Length")
        .and_then(|value| value.parse::<usize>().ok());
    let capacity = declared_len.unwrap_or(0).min(16 * 1024 * 1024);

    let mut buf = Vec::with_capacity(capacity);
    resp.into_reader()
        .take(MAX_PDB_SIZE as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed to read response body: {err}"))?;

    if buf.len() > MAX_PDB_SIZE {
        return Err(format!(
            "symbol file is larger than the {MAX_PDB_SIZE} byte safety limit"
        ));
    }

    Ok(Some(buf))
}

/// Download the PDB identified by `url`.
///
/// * `Ok(Some(bytes))` - symbol downloaded successfully.
/// * `Ok(None)`        - symbol is not published yet (HTTP 404).
/// * `Err(message)`    - proxy and direct download both failed.
///
/// The proxy is attempted first (it is expected to be running at boot). Any
/// transport/timeout/HTTP failure falls back to a direct connection. The
/// default `ureq` agent has **no read timeout**, so every request here is
/// bounded by an explicit total timeout.
pub fn fetch(url: String) -> Result<Option<Vec<u8>>, String> {
    let proxy = if host_bypasses_proxy(SYMBOL_HOST) {
        println!("Symbol host is in NO_PROXY; skipping proxy.");
        None
    } else {
        detect_proxy()
    };

    let mut failures: Vec<String> = Vec::new();

    if let Some(proxy_url) = proxy {
        match ureq::Proxy::new(proxy_url.as_str()) {
            Ok(proxy) => {
                let agent = build_agent(Some(proxy), PROXY_TIMEOUT);
                println!("Fetching PDB via proxy {proxy_url}...");
                match fetch_once(&agent, &url) {
                    Ok(result) => {
                        println!("Proxy fetch succeeded.");
                        return Ok(result);
                    }
                    Err(err) => failures.push(format!("proxy {proxy_url}: {err}")),
                }
            }
            Err(err) => failures.push(format!("invalid proxy {proxy_url}: {err}")),
        }
    } else {
        println!("No proxy configured; fetching directly...");
    }

    let agent = build_agent(None, DIRECT_TIMEOUT);
    println!("Fetching PDB directly...");
    match fetch_once(&agent, &url) {
        Ok(result) => {
            if !failures.is_empty() {
                println!("Direct fetch succeeded after proxy failure.");
            }
            Ok(result)
        }
        Err(err) => {
            failures.push(format!("direct: {err}"));
            Err(format!("PDB download failed — {}", failures.join("; ")))
        }
    }
}
