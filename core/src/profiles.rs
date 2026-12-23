//! Anti-DPI profiles (4 built-in) + runtime parameter resolution.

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
    pub iran_vcpu: u32,
    pub iran_ram_mb: u32,
    pub exit_vcpu: u32,
    pub exit_ram_mb: u32,
}

pub const PROFILES: [Profile; 4] = [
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
        iran_vcpu: 1,
        iran_ram_mb: 512,
        exit_vcpu: 1,
        exit_ram_mb: 512,
    },
    Profile {
        name: "fast",
        label_en: "Fast",
        label_fa: "پرسرعت",
        padding_min: 0,
        padding_max: 0,
        fragment: 0,
        fragment_jitter_ms: 0,
        chaff_min_ms: 0,
        chaff_max_ms: 0,
        sessions: 2,
        frame_size: 60000,
        iran_vcpu: 1,
        iran_ram_mb: 512,
        exit_vcpu: 1,
        exit_ram_mb: 512,
    },
    Profile {
        name: "stealth",
        label_en: "Stealth",
        label_fa: "ضد-DPI",
        padding_min: 32,
        padding_max: 192,
        fragment: 512,
        fragment_jitter_ms: 5,
        chaff_min_ms: 15000,
        chaff_max_ms: 45000,
        sessions: 2,
        frame_size: 16384,
        iran_vcpu: 2,
        iran_ram_mb: 1024,
        exit_vcpu: 2,
        exit_ram_mb: 1024,
    },
    Profile {
        name: "extreme",
        label_en: "Extreme",
        label_fa: "حداکثر قدرت",
        padding_min: 64,
        padding_max: 384,
        fragment: 256,
        fragment_jitter_ms: 12,
        chaff_min_ms: 4000,
        chaff_max_ms: 12000,
        sessions: 4,
        frame_size: 16384,
        iran_vcpu: 2,
        iran_ram_mb: 2048,
        exit_vcpu: 4,
        exit_ram_mb: 2048,
    },
];

pub fn get(name: &str) -> Option<&'static Profile> {
    let n = name.trim().to_ascii_lowercase();
    PROFILES.iter().find(|p| p.name == n)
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
                "recommended": {
                    "iran": {"vcpu": p.iran_vcpu, "ram_mb": p.iran_ram_mb},
                    "exit": {"vcpu": p.exit_vcpu, "ram_mb": p.exit_ram_mb}
                }
            })
        })
        .collect();
    serde_json::to_string_pretty(&json!({"core": crate::VERSION, "profiles": profiles}))
        .unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_metadata() {
        let j: serde_json::Value = serde_json::from_str(&list_json()).unwrap();
        let arr = j["profiles"].as_array().unwrap();
        assert_eq!(arr.len(), 4);
        let names: Vec<&str> = arr.iter().map(|p| p["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["balanced", "fast", "stealth", "extreme"]);
        for p in arr {
            assert!(p["recommended"]["iran"]["vcpu"].as_u64().unwrap() >= 1);
            assert!(p["recommended"]["exit"]["ram_mb"].as_u64().unwrap() >= 512);
            assert!(!p["label_fa"].as_str().unwrap().is_empty());
        }
        assert_eq!(get("FAST").unwrap().name, "fast");
        assert!(get("nope").is_none());
    }

    #[test]
    fn profile_tiers_escalate() {
        let fast = get("fast").unwrap();
        let stealth = get("stealth").unwrap();
        let extreme = get("extreme").unwrap();
        assert_eq!(fast.padding_max, 0);
        assert!(stealth.padding_max > fast.padding_max);
        assert!(stealth.fragment > 0 && stealth.chaff_max_ms > 0);
        assert!(extreme.padding_max > stealth.padding_max);
        assert!(extreme.fragment < stealth.fragment);
        assert!(extreme.sessions > stealth.sessions);
    }

    #[test]
    fn overrides_apply_and_clamp() {
        let base = get("fast").unwrap();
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
