//! Anti-DPI profiles (4 manual + adaptive) + runtime parameter resolution.

use crate::config::Overrides;
use serde_json::json;

#[derive(Debug, Clone, Copy)]
pub struct Profile {
    pub name: &'static str,
    pub label_en: &'static str,
    pub label_fa: &'static str,
    pub padding_min: usize,
    pub padding_max: usize,
    /// 0 = fragmentation off; otherwise max wire chunk size in bytes
    pub fragment: usize,
    pub fragment_jitter_ms: u64,
    /// 0 = chaff off; otherwise random interval range in ms
    pub chaff_min_ms: u64,
    pub chaff_max_ms: u64,
    pub sessions: usize,
    pub frame_size: usize,
    /// mux tuning: per-stream queue, session output queue, max DATA frame
    pub stream_q: usize,
    pub out_q: usize,
    pub max_data: usize,
    pub iran_vcpu: u32,
    pub iran_ram_mb: u32,
    pub exit_vcpu: u32,
    pub exit_ram_mb: u32,
}

pub const PROFILES: [Profile; 5] = [
    Profile {
        name: "balanced",
        label_en: "Balanced",
        label_fa: "عادی",
        padding_min: 16,
        padding_max: 96,
        fragment: 0,
        fragment_jitter_ms: 0,
        chaff_min_ms: 0,
        chaff_max_ms: 0,
        sessions: 2,
        frame_size: 32768,
        stream_q: 128,
        out_q: 512,
        max_data: 32768,
        iran_vcpu: 1,
        iran_ram_mb: 512,
        exit_vcpu: 1,
        exit_ram_mb: 512,
    },
    Profile {
        name: "gaming",
        label_en: "Gaming",
        label_fa: "گیمینگ / پینگ پایین",
        // fixed minimal padding, zero jitter, no fragmentation, no chaff
        padding_min: 8,
        padding_max: 8,
        fragment: 0,
        fragment_jitter_ms: 0,
        chaff_min_ms: 0,
        chaff_max_ms: 0,
        sessions: 2,
        frame_size: 16384,
        stream_q: 128,
        out_q: 512,
        max_data: 16384,
        iran_vcpu: 1,
        iran_ram_mb: 512,
        exit_vcpu: 1,
        exit_ram_mb: 512,
    },
    Profile {
        name: "throughput",
        label_en: "Throughput",
        label_fa: "پهنای باند بالا / دانلود",
        padding_min: 4,
        padding_max: 16,
        fragment: 0,
        fragment_jitter_ms: 0,
        chaff_min_ms: 0,
        chaff_max_ms: 0,
        sessions: 4,
        frame_size: 60000,
        stream_q: 256,
        out_q: 1024,
        max_data: 65536,
        iran_vcpu: 2,
        iran_ram_mb: 1024,
        exit_vcpu: 2,
        exit_ram_mb: 1024,
    },
    Profile {
        name: "stealth",
        label_en: "Stealth",
        label_fa: "ضد-DPI سنگین",
        padding_min: 32,
        padding_max: 192,
        fragment: 512,
        fragment_jitter_ms: 5,
        chaff_min_ms: 15000,
        chaff_max_ms: 45000,
        sessions: 2,
        frame_size: 16384,
        stream_q: 96,
        out_q: 512,
        max_data: 16384,
        iran_vcpu: 2,
        iran_ram_mb: 1024,
        exit_vcpu: 2,
        exit_ram_mb: 1024,
    },
    Profile {
        name: "adaptive",
        label_en: "Adaptive",
        label_fa: "هوشمند (تطبیقی)",
        // Base parameters mirror balanced; with profile=adaptive the dialer
        // lets the bounded adaptive engine pick the healthiest (transport,
        // profile) combo per peer from real observed events.
        padding_min: 16,
        padding_max: 96,
        fragment: 0,
        fragment_jitter_ms: 0,
        chaff_min_ms: 0,
        chaff_max_ms: 0,
        sessions: 2,
        frame_size: 32768,
        stream_q: 128,
        out_q: 512,
        max_data: 32768,
        iran_vcpu: 1,
        iran_ram_mb: 512,
        exit_vcpu: 1,
        exit_ram_mb: 512,
    },
];

/// Legacy profile names kept as aliases so old configs never crash.
const ALIASES: [(&str, &str); 2] = [("fast", "gaming"), ("extreme", "stealth")];

pub fn get(name: &str) -> Option<&'static Profile> {
    let n = name.trim().to_ascii_lowercase();
    if let Some(p) = PROFILES.iter().find(|p| p.name == n) {
        return Some(p);
    }
    ALIASES
        .iter()
        .find(|(a, _)| *a == n)
        .and_then(|(_, target)| PROFILES.iter().find(|p| p.name == *target))
}

/// Runtime parameters actually used by `secure` / `proxy`.
#[derive(Debug, Clone)]
pub struct DpiParams {
    pub padding_min: usize,
    pub padding_max: usize,
    pub fragment: usize,
    pub fragment_jitter_ms: u64,
    pub chaff_min_ms: u64,
    pub chaff_max_ms: u64,
    pub sessions: usize,
    pub frame_size: usize,
    pub stream_q: usize,
    pub out_q: usize,
    pub max_data: usize,
}

impl DpiParams {
    pub fn resolve(profile: &Profile, o: &Overrides) -> Self {
        let mut p = DpiParams {
            padding_min: profile.padding_min,
            padding_max: profile.padding_max,
            fragment: profile.fragment,
            fragment_jitter_ms: profile.fragment_jitter_ms,
            chaff_min_ms: profile.chaff_min_ms,
            chaff_max_ms: profile.chaff_max_ms,
            sessions: profile.sessions,
            frame_size: profile.frame_size,
            stream_q: profile.stream_q,
            out_q: profile.out_q,
            max_data: profile.max_data,
        };
        if let Some(v) = o.padding_min {
            p.padding_min = v;
        }
        if let Some(v) = o.padding_max {
            p.padding_max = v;
        }
        if let Some(v) = o.fragment {
            p.fragment = v;
        }
        if let Some(v) = o.fragment_jitter_ms {
            p.fragment_jitter_ms = v;
        }
        if let Some(v) = o.chaff_min_ms {
            p.chaff_min_ms = v;
        }
        if let Some(v) = o.chaff_max_ms {
            p.chaff_max_ms = v;
        }
        if let Some(v) = o.sessions {
            p.sessions = v;
        }
        if let Some(v) = o.frame_size {
            p.frame_size = v;
        }
        // bounds: record payload is u16, keep frames well under MAX_WIRE
        p.frame_size = p.frame_size.clamp(1024, 60000);
        p.padding_max = p.padding_max.min(8192);
        p.padding_min = p.padding_min.min(p.padding_max);
        p.fragment = p.fragment.min(60000);
        p.fragment_jitter_ms = p.fragment_jitter_ms.min(1000);
        p.chaff_min_ms = p.chaff_min_ms.min(p.chaff_max_ms);
        p.sessions = p.sessions.clamp(1, 16);
        p.stream_q = p.stream_q.clamp(16, 1024);
        p.out_q = p.out_q.clamp(64, 4096);
        p.max_data = p.max_data.clamp(4096, 65536);
        p
    }
}

pub fn list_json() -> String {
    let profiles: Vec<_> = PROFILES
        .iter()
        .map(|p| {
            json!({
                "name": p.name,
                "label_en": p.label_en,
                "label_fa": p.label_fa,
                "padding": {"min": p.padding_min, "max": p.padding_max},
                "fragmentation": {"chunk": p.fragment, "jitter_ms": p.fragment_jitter_ms},
                "chaff": {"min_ms": p.chaff_min_ms, "max_ms": p.chaff_max_ms},
                "sessions": p.sessions,
                "frame_size": p.frame_size,
                "mux": {"stream_q": p.stream_q, "out_q": p.out_q, "max_data": p.max_data},
                "recommended": {
                    "iran": {"vcpu": p.iran_vcpu, "ram_mb": p.iran_ram_mb},
                    "exit": {"vcpu": p.exit_vcpu, "ram_mb": p.exit_ram_mb}
                }
            })
        })
        .collect();
    serde_json::to_string_pretty(&json!({
        "core": crate::VERSION,
        "profiles": profiles,
        "aliases": {"fast": "gaming", "extreme": "stealth"}
    }))
    .unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_metadata() {
        let j: serde_json::Value = serde_json::from_str(&list_json()).unwrap();
        let arr = j["profiles"].as_array().unwrap();
        assert_eq!(arr.len(), 5);
        let names: Vec<&str> = arr.iter().map(|p| p["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            vec!["balanced", "gaming", "throughput", "stealth", "adaptive"]
        );
        assert_eq!(get("adaptive").unwrap().label_fa, "هوشمند (تطبیقی)");
        for p in arr {
            assert!(p["recommended"]["iran"]["vcpu"].as_u64().unwrap() >= 1);
            assert!(p["recommended"]["exit"]["ram_mb"].as_u64().unwrap() >= 512);
            assert!(!p["label_fa"].as_str().unwrap().is_empty());
        }
        assert_eq!(get("GAMING").unwrap().name, "gaming");
        assert!(get("nope").is_none());
    }

    #[test]
    fn legacy_aliases_map() {
        assert_eq!(get("fast").unwrap().name, "gaming");
        assert_eq!(get("extreme").unwrap().name, "stealth");
        assert_eq!(get(" Fast ").unwrap().name, "gaming");
    }

    #[test]
    fn profiles_are_distinct() {
        let balanced = get("balanced").unwrap();
        let gaming = get("gaming").unwrap();
        let throughput = get("throughput").unwrap();
        let stealth = get("stealth").unwrap();
        // gaming: fixed minimal padding, no jitter, no fragmentation, no chaff
        assert_eq!(gaming.padding_min, gaming.padding_max);
        assert!(gaming.padding_max <= balanced.padding_max);
        assert_eq!(gaming.fragment, 0);
        assert_eq!(gaming.fragment_jitter_ms, 0);
        assert_eq!(gaming.chaff_max_ms, 0);
        // throughput: bigger pool + buffers than balanced, no frag/chaff
        assert!(throughput.sessions > balanced.sessions);
        assert!(throughput.stream_q > balanced.stream_q);
        assert!(throughput.out_q > balanced.out_q);
        assert!(throughput.max_data >= balanced.max_data);
        assert_eq!(throughput.fragment, 0);
        assert_eq!(throughput.chaff_max_ms, 0);
        // stealth: random padding, jitter, fragmentation, idle chaff
        assert!(stealth.padding_max > stealth.padding_min);
        assert!(stealth.fragment > 0);
        assert!(stealth.fragment_jitter_ms > 0);
        assert!(stealth.chaff_max_ms > 0);
    }

    #[test]
    fn overrides_apply_and_clamp() {
        let base = get("gaming").unwrap();
        let o = Overrides {
            padding_min: Some(10),
            padding_max: Some(1),
            sessions: Some(99),
            frame_size: Some(10),
            ..Default::default()
        };
        let p = DpiParams::resolve(base, &o);
        assert_eq!(p.padding_max, 1);
        assert_eq!(p.padding_min, 1);
        assert_eq!(p.sessions, 16);
        assert_eq!(p.frame_size, 1024);
    }
}