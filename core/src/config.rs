//! Config parsing, port-list parser and IPv4/IPv6 address helpers.

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::net::SocketAddr;

pub const MAX_FWD_PORTS: usize = 64;
pub const DEFAULT_SNI: &str = "www.microsoft.com";
pub const DEFAULT_WS_PATH: &str = "/jooony";
pub const DEFAULT_ALPN: &str = "http/1.1";
pub const DEFAULT_FWD_LISTEN: &str = "0.0.0.0";

fn d_profile() -> String {
    "adaptive".into()
}
fn d_sni() -> String {
    DEFAULT_SNI.into()
}
fn d_ws_path() -> String {
    DEFAULT_WS_PATH.into()
}
fn d_alpn() -> String {
    DEFAULT_ALPN.into()
}
fn d_target_ratio() -> f64 {
    1.0
}

fn d_ratio_cap() -> u64 {
    25
}

fn d_fwd_listen() -> String {
    DEFAULT_FWD_LISTEN.into()
}
fn d_protocol() -> String {
    "both".into()
}

/// Optional per-field overrides on top of the selected profile.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Overrides {
    #[serde(default)]
    pub padding_min: Option<usize>,
    #[serde(default)]
    pub padding_max: Option<usize>,
    #[serde(default)]
    pub fragment: Option<usize>,
    #[serde(default)]
    pub fragment_jitter_ms: Option<u64>,
    #[serde(default)]
    pub chaff_min_ms: Option<u64>,
    #[serde(default)]
    pub chaff_max_ms: Option<u64>,
    #[serde(default)]
    pub sessions: Option<usize>,
    #[serde(default)]
    pub frame_size: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    /// "entry" (Iran) | "exit" (foreign)
    pub role: String,
    /// "direct" | "reverse"
    pub mode: String,
    /// "tcp" | "tls" | "httpupgrade" | "ws" | "auto"
    pub transport: String,
    /// ordered fallback chain used when transport == "auto"
    #[serde(default)]
    pub chain: Vec<String>,
    #[serde(default = "d_profile")]
    pub profile: String,
    /// tunnel listen address on the listening side: ip:port or [ipv6]:port
    #[serde(default)]
    pub listen: String,
    /// tunnel peer address on the dialing side: host:port or [ipv6]:port
    #[serde(default)]
    pub peer: String,
    /// this node's X25519 private key (base64, 32 bytes) from `genkey`
    pub key: String,
    /// the other node's X25519 public key (base64, 32 bytes)
    #[serde(default)]
    pub peer_key: String,
    /// optional pre-shared secret bound into the Noise handshake (prologue)
    #[serde(default)]
    pub psk: String,
    /// forwarded ports bound on the entry (Iran) side: "8080", "8080,8443", "8000-8005"
    #[serde(default)]
    pub fwd_ports: String,
    /// bind host for forwarded listeners on the entry side
    #[serde(default = "d_fwd_listen")]
    pub fwd_listen: String,
    /// forwarded protocol: "tcp" | "udp" | "both"; default "both" so every
    /// tunnel forwards TCP and UDP together. Legacy "tcp"/"udp" values are
    /// still accepted on read for backward compatibility.
    #[serde(default = "d_protocol")]
    pub protocol: String,
    #[serde(default = "d_sni")]
    pub sni: String,
    #[serde(default = "d_ws_path")]
    pub ws_path: String,
    #[serde(default = "d_alpn")]
    pub alpn: String,
    /// PEM cert for TLS (server cert if tls_key set; pinned peer cert on dialer)
    #[serde(default)]
    pub tls_cert: String,
    /// PEM private key for TLS server (empty + tls_cert empty = self-signed)
    #[serde(default)]
    pub tls_key: String,
    /// httpupgrade over TLS (Cloudflare orange-cloud / CDN: SNI + Host = sni)
    #[serde(default)]
    pub httpupgrade_tls: bool,
    /// unified TLS flag: enables TLS on transports that support it. For
    /// httpupgrade, `tls: true` is the canonical way to turn on TLS (the old
    /// `httpupgrade_tls` bool and the `httpupgrade_tls` transport alias are
    /// still honored for backward compatibility).
    #[serde(default)]
    pub tls: bool,
    /// optional localhost HTTP health endpoint, e.g. "127.0.0.1:9100"
    #[serde(default)]
    pub health_listen: String,
    /// state directory for governor/adaptive data; empty = current dir
    #[serde(default)]
    pub state_dir: String,
    /// concurrent mux lanes per tunnel: 0 = profile default (4 for balanced/
    /// ultra_speed/adaptive, 1 for gaming); explicit allowed 1..=8.
    #[serde(default)]
    pub stripe_lanes: u8,
    /// optional traffic-ratio balancing on Entry (OFF by default)
    #[serde(default)]
    pub ratio_balance: bool,
    #[serde(default = "d_target_ratio")]
    pub target_rx_ratio: f64,
    #[serde(default = "d_ratio_cap")]
    pub ratio_cap_mb_per_hour: u64,
    /// optional IPv6 backup address for dialer/lane failover (empty = IPv4-only)
    #[serde(default)]
    pub peer_v6: String,
    /// optional extra IPv6 listener address (empty = single listener as before)
    #[serde(default)]
    pub listen_v6: String,
    #[serde(default)]
    pub overrides: Overrides,
    /// Optional HAProxy PROXY Protocol v2 (binary) header on every new
    /// upstream TCP connection from the exit side (real client IP
    /// preservation for 3x-ui / Pasargad / XHTTP Separate Download).
    /// Default false = zero extra bytes (exact legacy behavior).
    #[serde(default)]
    pub proxy_protocol: bool,
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        if !matches!(self.role.as_str(), "entry" | "exit") {
            bail!("role must be 'entry' or 'exit'");
        }
        if !matches!(self.mode.as_str(), "direct" | "reverse") {
            bail!("mode must be 'direct' or 'reverse'");
        }
        self.transport_names()?;
        if crate::profiles::get(&self.profile).is_none() {
            bail!(
                "unknown profile '{}' (adaptive|balanced|ultra_speed|gaming; aliases: throughput, low_latency)",
                self.profile
            );
        }
        if self.key.trim().is_empty() {
            bail!("key is required (generate with: jooony-core genkey)");
        }
        if self.peer_key.trim().is_empty() {
            bail!("peer_key is required (the peer's public key from genkey)");
        }
        if self.is_dialer()? {
            if self.peer.trim().is_empty() {
                bail!("peer is required on the dialing side");
            }
        } else {
            if self.listen.trim().is_empty() {
                bail!("listen is required on the listening side");
            }
            parse_socket_addr(&self.listen).with_context(|| {
                format!(
                    "bad listen address '{}' (use ip:port or [ipv6]:port)",
                    self.listen
                )
            })?;
        }
        // Forward listeners always bind on the entry (Iran) node, in BOTH modes.
        if self.role == "entry" && self.fwd_ports_parsed()?.is_empty() {
            bail!("fwd_ports is required on the entry side");
        }
        if self.stripe_lanes > 8 {
            bail!("stripe_lanes must be between 1 and 8");
        }
        let proto = self.protocol.trim().to_ascii_lowercase();
        if !proto.is_empty() && !matches!(proto.as_str(), "tcp" | "udp" | "both") {
            bail!("protocol must be 'tcp' | 'udp' | 'both' (got '{}')", self.protocol);
        }
        if self.ratio_balance {
            if !self.target_rx_ratio.is_finite()
                || self.target_rx_ratio <= 0.0
                || self.target_rx_ratio > 10.0
            {
                bail!("target_rx_ratio must be greater than 0 and at most 10");
            }
            if self.ratio_cap_mb_per_hour == 0 {
                bail!("ratio_cap_mb_per_hour must be at least 1");
            }
        }
        if !self.peer_v6.trim().is_empty() && self.is_dialer()? {
            parse_socket_addr(self.peer_v6.trim())
                .context("bad peer_v6 address (use [ipv6]:port)")?;
        }
        if !self.listen_v6.trim().is_empty() && !self.is_dialer()? {
            parse_socket_addr(self.listen_v6.trim())
                .context("bad listen_v6 address (use [ipv6]:port)")?;
        }
        Ok(())
    }

    /// Effective mux lane count: explicit stripe_lanes (1..=8) or the profile
    /// default (4 for balanced/ultra_speed/adaptive, 1 for gaming).
    pub fn effective_lanes(&self, profile_name: &str) -> usize {
        if self.stripe_lanes == 0 {
            match profile_name {
                "gaming" => 1,
                _ => 4,
            }
        } else {
            self.stripe_lanes.clamp(1, 8) as usize
        }
    }

    /// true when this node dials the tunnel transport sessions.
    /// direct: Entry(Iran) dials Exit(Foreign); reverse: Exit(Foreign) dials Entry(Iran).
    /// Forwarding direction is independent of this: entry always listens on
    /// fwd_ports, exit always dials 127.0.0.1:<port>.
    pub fn is_dialer(&self) -> Result<bool> {
        match (self.role.as_str(), self.mode.as_str()) {
            ("entry", "direct") | ("exit", "reverse") => Ok(true),
            ("exit", "direct") | ("entry", "reverse") => Ok(false),
            _ => bail!("invalid role/mode combination"),
        }
    }

    /// True when httpupgrade should run over TLS: unified `tls: true`, the
    /// legacy `httpupgrade_tls` bool, or the legacy `httpupgrade_tls` transport
    /// alias (in `transport` or `chain`). Keeps live tunnels (tun-1, ...)
    /// working with zero config changes.
    pub fn is_httpupgrade_tls(&self) -> bool {
        self.tls
            || self.httpupgrade_tls
            || self.transport.trim().eq_ignore_ascii_case("httpupgrade_tls")
            || self
                .chain
                .iter()
                .any(|c| c.trim().eq_ignore_ascii_case("httpupgrade_tls"))
    }

    /// Resolved transport names in dial order ("auto" expands `chain`).
    /// `httpupgrade_tls` is accepted as a legacy alias for `httpupgrade`
    /// (with TLS implied via `is_httpupgrade_tls`).
    pub fn transport_names(&self) -> Result<Vec<String>> {
        fn norm(s: &str) -> String {
            let t = s.trim().to_ascii_lowercase();
            if t == "httpupgrade_tls" {
                "httpupgrade".to_string()
            } else {
                t
            }
        }
        fn allowed(n: &str) -> bool {
            matches!(n, "tcp" | "tls" | "httpupgrade" | "ws" | "kcp")
        }
        let t = norm(&self.transport);
        if t == "auto" {
            let names: Vec<String> = if self.chain.is_empty() {
                ["tcp", "tls", "httpupgrade", "ws"]
                    .iter()
                    .map(|s| s.to_string())
                    .collect()
            } else {
                self.chain.iter().map(|s| norm(s)).collect()
            };
            if names.is_empty() {
                bail!("auto chain is empty");
            }
            for n in &names {
                if !allowed(n) {
                    bail!("unknown transport '{n}' in chain (tcp|tls|httpupgrade|kcp|ws)");
                }
            }
            Ok(names)
        } else if allowed(&t) {
            Ok(vec![t])
        } else {
            bail!(
                "unknown transport '{}' (tcp|tls|httpupgrade|kcp|ws|auto)",
                self.transport
            );
        }
    }

    pub fn fwd_ports_parsed(&self) -> Result<Vec<u16>> {
        parse_ports(&self.fwd_ports)
    }
}

/// Parse "8080", "8080, 8443", "8000-8005" into a sorted, deduped, capped list.
pub fn parse_ports(raw: &str) -> Result<Vec<u16>> {
    let mut set: BTreeSet<u16> = BTreeSet::new();
    for part in raw
        .split(|c: char| c == ',' || c == ' ' || c == '\t' || c == '\n' || c == '\r')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        if let Some((a, b)) = part.split_once('-') {
            let a: u16 = a
                .trim()
                .parse()
                .with_context(|| format!("bad port range '{part}'"))?;
            let b: u16 = b
                .trim()
                .parse()
                .with_context(|| format!("bad port range '{part}'"))?;
            if a == 0 || b < a {
                bail!("bad port range '{part}'");
            }
            for p in a..=b {
                set.insert(p);
                if set.len() > MAX_FWD_PORTS {
                    bail!("too many forwarded ports (max {MAX_FWD_PORTS})");
                }
            }
        } else {
            let p: u16 = part.parse().with_context(|| format!("bad port '{part}'"))?;
            if p == 0 {
                bail!("bad port '{part}'");
            }
            set.insert(p);
            if set.len() > MAX_FWD_PORTS {
                bail!("too many forwarded ports (max {MAX_FWD_PORTS})");
            }
        }
    }
    Ok(set.into_iter().collect())
}

/// Strict listen address parser; supports "1.2.3.4:80" and "[::]:80" / "[::1]:80".
pub fn parse_socket_addr(raw: &str) -> Result<SocketAddr> {
    let s = raw.trim();
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(sa);
    }
    if s.starts_with('[') {
        bail!("invalid IPv6 socket address '{s}'");
    }
    if s.matches(':').count() > 1 {
        bail!("IPv6 literals must be bracketed, e.g. [::]:8443 (got '{s}')");
    }
    bail!("invalid socket address '{s}' (expected ip:port or [ipv6]:port)");
}

/// Join a bind host (v4, hostname or bare IPv6 like "::" / "::1") with a port.
pub fn join_host_port(host: &str, port: u16) -> String {
    let h = host.trim();
    if h.is_empty() {
        return format!("[::]:{port}");
    }
    if h.starts_with('[') {
        return format!("{h}:{port}");
    }
    if h.contains(':') {
        return format!("[{h}]:{port}");
    }
    format!("{h}:{port}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_parser_single_list_range() {
        assert_eq!(parse_ports("443").unwrap(), vec![443]);
        assert_eq!(
            parse_ports("8080, 8443").unwrap(),
            vec![8080, 8443]
        );
        assert_eq!(
            parse_ports(" 8000-8002 ,8080,8001 ").unwrap(),
            vec![8000, 8001, 8002, 8080]
        );
        assert!(parse_ports("").unwrap().is_empty());
    }

    #[test]
    fn port_parser_rejects_bad_and_caps() {
        assert!(parse_ports("abc").is_err());
        assert!(parse_ports("8005-8000").is_err());
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("1-65535").is_err());
        assert!(parse_ports("1-64").unwrap().len() == 64);
        assert!(parse_ports("1-65").is_err());
    }

    #[test]
    fn ipv6_and_ipv4_addr_parsing() {
        assert!(parse_socket_addr("[::]:8443").unwrap().is_ipv6());
        assert!(parse_socket_addr("[::1]:80").unwrap().is_ipv6());
        assert!(parse_socket_addr("127.0.0.1:80").unwrap().is_ipv4());
        assert!(parse_socket_addr("::1:80").is_err());
        assert!(parse_socket_addr("nope").is_err());
        assert_eq!(join_host_port("::", 443), "[::]:443");
        assert_eq!(join_host_port("::1", 443), "[::1]:443");
        assert_eq!(join_host_port("[::1]", 443), "[::1]:443");
        assert_eq!(join_host_port("127.0.0.1", 443), "127.0.0.1:443");
        assert_eq!(join_host_port("", 443), "[::]:443");
    }

    fn base_cfg(v: serde_json::Value) -> Config {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn dialer_roles_and_validation() {
        let cfg = base_cfg(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "tcp",
            "listen": "", "peer": "1.2.3.4:8443",
            "key": "k", "peer_key": "p", "fwd_ports": "8080", "fwd_listen": "::"
        }));
        assert!(cfg.is_dialer().unwrap());
        cfg.validate().unwrap();

        let rev = base_cfg(serde_json::json!({
            "role": "exit", "mode": "reverse", "transport": "auto",
            "listen": "", "peer": "[2001:db8::1]:8443",
            "key": "k", "peer_key": "p", "fwd_ports": "8000-8001"
        }));
        assert!(rev.is_dialer().unwrap());
        assert_eq!(rev.fwd_ports_parsed().unwrap(), vec![8000, 8001]);
        assert_eq!(rev.transport_names().unwrap().len(), 4);
        rev.validate().unwrap();

        let no_fwd = base_cfg(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "tcp",
            "listen": "", "peer": "1.2.3.4:8443", "key": "k", "peer_key": "p"
        }));
        assert!(no_fwd.validate().is_err());

        // reverse: entry listens for the tunnel but STILL owns fwd_ports;
        // exit dials the tunnel and must NOT need fwd_ports.
        let rev_entry = base_cfg(serde_json::json!({
            "role": "entry", "mode": "reverse", "transport": "tcp",
            "listen": "0.0.0.0:8443", "peer": "", "key": "k", "peer_key": "p",
            "fwd_ports": "2340"
        }));
        assert!(!rev_entry.is_dialer().unwrap());
        rev_entry.validate().unwrap();
        let rev_entry_no_fwd = base_cfg(serde_json::json!({
            "role": "entry", "mode": "reverse", "transport": "tcp",
            "listen": "0.0.0.0:8443", "peer": "", "key": "k", "peer_key": "p"
        }));
        assert!(rev_entry_no_fwd.validate().is_err());
        let rev_exit = base_cfg(serde_json::json!({
            "role": "exit", "mode": "reverse", "transport": "tcp",
            "listen": "", "peer": "1.2.3.4:8443", "key": "k", "peer_key": "p"
        }));
        assert!(rev_exit.is_dialer().unwrap());
        rev_exit.validate().unwrap();
    }

    #[test]
    fn listener_roles_and_validation() {
        let cfg = base_cfg(serde_json::json!({
            "role": "exit", "mode": "direct", "transport": "tcp",
            "listen": "[::]:8443", "peer": "", "key": "k", "peer_key": "p"
        }));
        assert!(!cfg.is_dialer().unwrap());
        cfg.validate().unwrap();

        let bad = base_cfg(serde_json::json!({
            "role": "exit", "mode": "direct", "transport": "tcp",
            "listen": "::1:8443", "peer": "", "key": "k", "peer_key": "p"
        }));
        assert!(bad.validate().is_err());

        let bad_t = base_cfg(serde_json::json!({
            "role": "entry", "mode": "reverse", "transport": "carrier-pigeon",
            "listen": "127.0.0.1:1", "peer": "", "key": "k", "peer_key": "p"
        }));
        assert!(bad_t.validate().is_err());

        let no_peer_key = base_cfg(serde_json::json!({
            "role": "entry", "mode": "reverse", "transport": "tcp",
            "listen": "127.0.0.1:1", "peer": "", "key": "k"
        }));
        assert!(no_peer_key.validate().is_err());
    }
    #[test]
    fn stripe_lanes_and_ratio_defaults_backward_compatible() {
        // legacy config without the new fields: defaults apply, validates OK
        let cfg = base_cfg(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "tcp",
            "listen": "", "peer": "1.2.3.4:8443", "key": "k", "peer_key": "p",
            "fwd_ports": "8080"
        }));
        assert_eq!(cfg.stripe_lanes, 0);
        assert!(!cfg.ratio_balance);
        assert_eq!(cfg.target_rx_ratio, 1.0);
        assert_eq!(cfg.ratio_cap_mb_per_hour, 25);
        assert_eq!(cfg.effective_lanes("balanced"), 4);
        assert_eq!(cfg.effective_lanes("ultra_speed"), 4);
        assert_eq!(cfg.effective_lanes("adaptive"), 4);
        assert_eq!(cfg.effective_lanes("gaming"), 1);
        cfg.validate().unwrap();

        // explicit lanes 1..=8 accepted, 1 still valid, >8 rejected
        for n in 1..=8u8 {
            let c = base_cfg(serde_json::json!({
                "role": "entry", "mode": "direct", "transport": "tcp",
                "listen": "", "peer": "1.2.3.4:8443", "key": "k", "peer_key": "p",
                "fwd_ports": "8080", "stripe_lanes": n
            }));
            c.validate().unwrap();
            assert_eq!(c.effective_lanes("gaming"), n as usize);
        }
        let too_many = base_cfg(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "tcp",
            "listen": "", "peer": "1.2.3.4:8443", "key": "k", "peer_key": "p",
            "fwd_ports": "8080", "stripe_lanes": 9
        }));
        assert!(too_many.validate().is_err());

        let bad_ratio = base_cfg(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "tcp",
            "listen": "", "peer": "1.2.3.4:8443", "key": "k", "peer_key": "p",
            "fwd_ports": "8080", "ratio_balance": true, "target_rx_ratio": -1.0
        }));
        assert!(bad_ratio.validate().is_err());
        let bad_cap = base_cfg(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "tcp",
            "listen": "", "peer": "1.2.3.4:8443", "key": "k", "peer_key": "p",
            "fwd_ports": "8080", "ratio_balance": true, "ratio_cap_mb_per_hour": 0
        }));
        assert!(bad_cap.validate().is_err());
        let good_ratio = base_cfg(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "tcp",
            "listen": "", "peer": "1.2.3.4:8443", "key": "k", "peer_key": "p",
            "fwd_ports": "8080", "ratio_balance": true, "target_rx_ratio": 1.5,
            "ratio_cap_mb_per_hour": 10, "stripe_lanes": 4
        }));
        good_ratio.validate().unwrap();
        assert_eq!(good_ratio.target_rx_ratio, 1.5);

        // optional IPv6 addresses validate only when configured
        let v6 = base_cfg(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "tcp",
            "listen": "", "peer": "1.2.3.4:8443", "peer_v6": "[2001:db8::1]:8443",
            "key": "k", "peer_key": "p", "fwd_ports": "8080"
        }));
        v6.validate().unwrap();
        let badv6 = base_cfg(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "tcp",
            "listen": "", "peer": "1.2.3.4:8443", "peer_v6": "not-an-addr",
            "key": "k", "peer_key": "p", "fwd_ports": "8080"
        }));
        assert!(badv6.validate().is_err());
    }

    #[test]
    fn tls_flag_and_httpupgrade_tls_alias_backward_compat() {
        // New unified form: transport=httpupgrade + tls:true
        let new = base_cfg(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "httpupgrade",
            "tls": true, "listen": "", "peer": "1.2.3.4:8443",
            "key": "k", "peer_key": "p", "fwd_ports": "8080"
        }));
        assert_eq!(new.transport_names().unwrap(), vec!["httpupgrade".to_string()]);
        assert!(new.is_httpupgrade_tls());
        new.validate().unwrap();

        // Legacy transport alias httpupgrade_tls -> httpupgrade + tls implied
        let alias = base_cfg(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "httpupgrade_tls",
            "listen": "", "peer": "1.2.3.4:8443",
            "key": "k", "peer_key": "p", "fwd_ports": "8080"
        }));
        assert_eq!(alias.transport_names().unwrap(), vec!["httpupgrade".to_string()]);
        assert!(alias.is_httpupgrade_tls());
        alias.validate().unwrap();

        // Legacy httpupgrade_tls bool still honored
        let legacy_bool = base_cfg(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "httpupgrade",
            "httpupgrade_tls": true, "listen": "", "peer": "1.2.3.4:8443",
            "key": "k", "peer_key": "p", "fwd_ports": "8080"
        }));
        assert!(legacy_bool.is_httpupgrade_tls());

        // Plain httpupgrade stays plain (no TLS)
        let plain = base_cfg(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "httpupgrade",
            "listen": "", "peer": "1.2.3.4:8443",
            "key": "k", "peer_key": "p", "fwd_ports": "8080"
        }));
        assert!(!plain.is_httpupgrade_tls());

        // kcp accepted, including in an auto chain
        let kcp = base_cfg(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "kcp",
            "listen": "", "peer": "1.2.3.4:8443",
            "key": "k", "peer_key": "p", "fwd_ports": "8080"
        }));
        assert_eq!(kcp.transport_names().unwrap(), vec!["kcp".to_string()]);
        kcp.validate().unwrap();
        let chain = base_cfg(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "auto",
            "chain": ["httpupgrade_tls", "kcp"],
            "listen": "", "peer": "1.2.3.4:8443",
            "key": "k", "peer_key": "p", "fwd_ports": "8080"
        }));
        assert_eq!(
            chain.transport_names().unwrap(),
            vec!["httpupgrade".to_string(), "kcp".to_string()]
        );
        assert!(chain.is_httpupgrade_tls());
        chain.validate().unwrap();
    }

    /// Default forward bind host must be the IPv4 wildcard so entry forward
    /// listeners accept IPv4 client connections by default. The previous
    /// default ("::") bound an IPv6-only socket on bindv6only=1 hosts,
    /// refusing IPv4 clients to 0.0.0.0:<fwd_port> (0 B tx / connection
    /// refused). Operators who need IPv6 can set fwd_listen="::" explicitly.
    #[test]
    fn default_fwd_listen_is_ipv4_wildcard() {
        let cfg: Config = serde_json::from_value(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "tcp",
            "listen": "", "peer": "1.2.3.4:8443",
            "key": "k", "peer_key": "p", "fwd_ports": "8080",
        }))
        .unwrap();
        assert_eq!(cfg.fwd_listen, "0.0.0.0");
        cfg.validate().unwrap();
    }

    /// core 0.6.2: proxy_protocol defaults to false (zero extra bytes on the
    /// wire) for 100% backward compatibility with existing configs/tunnels.
    #[test]
    fn proxy_protocol_defaults_off() {
        let cfg: Config = serde_json::from_value(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "tcp",
            "listen": "", "peer": "1.2.3.4:8443",
            "key": "k", "peer_key": "p", "fwd_ports": "8080",
        }))
        .unwrap();
        assert!(!cfg.proxy_protocol, "proxy_protocol must default to false");
        cfg.validate().unwrap();

        let on: Config = serde_json::from_value(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "tcp",
            "listen": "", "peer": "1.2.3.4:8443",
            "key": "k", "peer_key": "p", "fwd_ports": "8080",
            "proxy_protocol": true
        }))
        .unwrap();
        assert!(on.proxy_protocol);
        on.validate().unwrap();
    }

    /// core 0.6.0: protocol defaults to "both" (TCP+UDP forwarding always on)
    /// and older explicit "tcp"/"udp" values still parse and validate.
    #[test]
    fn default_protocol_is_both_and_legacy_parses() {
        let cfg: Config = serde_json::from_value(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "tcp",
            "listen": "", "peer": "1.2.3.4:8443",
            "key": "k", "peer_key": "p", "fwd_ports": "8080",
        }))
        .unwrap();
        assert_eq!(cfg.protocol, "both");
        cfg.validate().unwrap();

        for legacy in ["tcp", "udp", "both"] {
            let c = base_cfg(serde_json::json!({
                "role": "entry", "mode": "direct", "transport": "tcp",
                "listen": "", "peer": "1.2.3.4:8443",
                "key": "k", "peer_key": "p", "fwd_ports": "8080",
                "protocol": legacy
            }));
            assert_eq!(c.protocol, legacy);
            c.validate().unwrap();
        }
        // empty = legacy default (tcp on both ends), still accepted
        let empty = base_cfg(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "tcp",
            "listen": "", "peer": "1.2.3.4:8443",
            "key": "k", "peer_key": "p", "fwd_ports": "8080",
            "protocol": ""
        }));
        empty.validate().unwrap();
        let bad = base_cfg(serde_json::json!({
            "role": "entry", "mode": "direct", "transport": "tcp",
            "listen": "", "peer": "1.2.3.4:8443",
            "key": "k", "peer_key": "p", "fwd_ports": "8080",
            "protocol": "sctp"
        }));
        assert!(bad.validate().is_err());
    }

}