//! Bounded per-peer adaptive route scoring.
//!
//! Keeps scores for (transport, profile) combinations per peer from real
//! events (handshake ok/fail, TCP reset, timeout, dead-session drop, RTT),
//! cools down repeatedly failing / sharply degrading routes and picks the
//! healthiest candidate. Strictly local statistics: no self-modification and
//! no external AI/API. State is persisted atomically inside the tunnel state
//! directory and bounded by the Resource Governor's disk cap.

use crate::governor;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const FAIL_THRESHOLD: u32 = 3;
pub const COOLDOWN_BASE_S: u64 = 30;
pub const COOLDOWN_MAX_S: u64 = 300;
/// A successful dial whose RTT is this many times worse than the running
/// average is treated as a sharp degradation and cooled down briefly.
const RTT_DEGRADE_FACTOR: u64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Ok,
    HandshakeFail,
    Reset,
    Timeout,
    DeadDrop,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Entry {
    #[serde(default)]
    pub ok: u32,
    #[serde(default)]
    pub fail: u32,
    #[serde(default)]
    pub resets: u32,
    #[serde(default)]
    pub timeouts: u32,
    #[serde(default)]
    pub dead_drops: u32,
    #[serde(default)]
    pub rtt_sum_ms: u64,
    #[serde(default)]
    pub rtt_n: u32,
    #[serde(default)]
    pub consec_fail: u32,
    #[serde(default)]
    pub cooldown_until: u64,
    #[serde(default)]
    pub last_seen: u64,
    #[serde(default)]
    pub last_ok: u64,
}

impl Entry {
    pub fn avg_rtt_ms(&self) -> u64 {
        if self.rtt_n == 0 {
            0
        } else {
            self.rtt_sum_ms / self.rtt_n as u64
        }
    }

    pub fn failures(&self) -> u32 {
        self.fail
            .saturating_add(self.resets)
            .saturating_add(self.timeouts)
            .saturating_add(self.dead_drops)
    }

    /// Higher is better. Success/failure ratio minus a small RTT penalty;
    /// entries currently in cooldown are effectively excluded.
    pub fn score(&self, now: u64) -> f64 {
        let mut s = (self.ok as f64 + 1.0) / (self.failures() as f64 + 1.0);
        let avg = self.avg_rtt_ms() as f64;
        if avg > 0.0 {
            s -= (avg / 2000.0).min(0.5);
        }
        if self.cooldown_until > now {
            s *= 0.05;
        }
        s
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct State {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    entries: BTreeMap<String, Entry>,
    #[serde(default)]
    chosen: Option<String>,
}

pub struct AdaptiveEngine {
    state_file: PathBuf,
    state_dir: PathBuf,
    cap_bytes: u64,
    state: Mutex<State>,
}

fn key_of(peer: &str, transport: &str, profile: &str) -> String {
    format!("{peer}|{transport}|{profile}")
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl AdaptiveEngine {
    pub fn load(gov: &governor::Governor) -> Self {
        let state_file = gov.state_file();
        let cap = gov.mem_cap_bytes();
        let mut st = State {
            version: 1,
            entries: BTreeMap::new(),
            chosen: None,
        };
        if let Ok(raw) = fs::read(&state_file) {
            if raw.len() as u64 <= governor::MEM_CAP_MAX_BYTES {
                if let Ok(mut parsed) = serde_json::from_slice::<State>(&raw) {
                    parsed.version = 1;
                    st = parsed;
                }
            }
        }
        AdaptiveEngine {
            state_file,
            state_dir: gov.state_dir.clone(),
            cap_bytes: cap,
            state: Mutex::new(st),
        }
    }

    /// Pick the best healthy candidate; if every candidate is cooling down,
    /// re-probe the one whose cooldown expires first.
    pub fn choose(&self, peer: &str, candidates: &[(String, String)]) -> (String, String) {
        if candidates.is_empty() {
            return (String::new(), String::new());
        }
        let now = unix_now();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut best: Option<(&(String, String), f64)> = None;
        let mut cooled: Option<(&(String, String), u64)> = None;
        for c in candidates {
            let key = key_of(peer, &c.0, &c.1);
            let e = st.entries.get(&key);
            let cd = e.map(|x| x.cooldown_until).unwrap_or(0);
            if cd > now {
                if cooled.map(|(_, u)| cd < u).unwrap_or(true) {
                    cooled = Some((c, cd));
                }
                continue;
            }
            let sc = e.map(|x| x.score(now)).unwrap_or(0.5);
            if best.map(|(_, b)| sc > b).unwrap_or(true) {
                best = Some((c, sc));
            }
        }
        let chosen = match (best, cooled) {
            (Some((c, _)), _) => c.clone(),
            (None, Some((c, _))) => c.clone(),
            _ => candidates[0].clone(),
        };
        st.chosen = Some(format!("{}:{}", chosen.0, chosen.1));
        chosen
    }

    pub fn record(
        &self,
        peer: &str,
        transport: &str,
        profile: &str,
        ev: Event,
        rtt_ms: Option<u64>,
    ) {
        let now = unix_now();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let e = st
                .entries
                .entry(key_of(peer, transport, profile))
                .or_default();
            e.last_seen = now;
            match ev {
                Event::Ok => {
                    let prev_avg = e.avg_rtt_ms();
                    if let Some(r) = rtt_ms {
                        e.rtt_sum_ms = e.rtt_sum_ms.saturating_add(r);
                        e.rtt_n = e.rtt_n.saturating_add(1);
                        // Sharp degradation: much slower than the running average.
                        if e.rtt_n >= 3 && prev_avg > 0 && r > prev_avg.saturating_mul(RTT_DEGRADE_FACTOR)
                        {
                            e.cooldown_until = now.saturating_add(COOLDOWN_BASE_S / 2);
                        }
                    }
                    e.ok = e.ok.saturating_add(1);
                    e.consec_fail = 0;
                    if e.cooldown_until <= now {
                        e.cooldown_until = 0;
                    }
                    e.last_ok = now;
                }
                Event::HandshakeFail => {
                    e.fail = e.fail.saturating_add(1);
                    e.consec_fail = e.consec_fail.saturating_add(1);
                }
                Event::Reset => {
                    e.resets = e.resets.saturating_add(1);
                    e.consec_fail = e.consec_fail.saturating_add(1);
                }
                Event::Timeout => {
                    e.timeouts = e.timeouts.saturating_add(1);
                    e.consec_fail = e.consec_fail.saturating_add(1);
                }
                Event::DeadDrop => {
                    e.dead_drops = e.dead_drops.saturating_add(1);
                    e.consec_fail = e.consec_fail.saturating_add(1);
                }
            }
            if ev != Event::Ok && e.consec_fail >= FAIL_THRESHOLD {
                let step = (e.consec_fail - FAIL_THRESHOLD).min(4);
                let cd = (COOLDOWN_BASE_S << step).min(COOLDOWN_MAX_S);
                e.cooldown_until = now.saturating_add(cd);
            }
        }
        self.persist();
    }

    /// Atomically write the state, pruning only the oldest / lowest-value
    /// entries when approaching the disk cap or when free disk is below the
    /// safe margin. Old learned data is kept as long as space allows.
    pub fn persist(&self) {
        let now = unix_now();
        let free = governor::disk_free_mb(&self.state_dir.to_string_lossy());
        let dynamic_cap = if free > 0 {
            governor::mem_cap_for_free_mb(free).min(self.cap_bytes)
        } else {
            self.cap_bytes
        };
        let cap = dynamic_cap.max(governor::MEM_CAP_MIN_BYTES);
        let target = if free > 0 && free < governor::SAFE_DISK_MARGIN_MB {
            governor::MEM_CAP_MIN_BYTES.min(cap)
        } else {
            cap
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut data = serde_json::to_vec(&*st).unwrap_or_else(|_| b"{}".to_vec());
        while data.len() as u64 > target && !st.entries.is_empty() {
            // Drop the lowest-value slice (oldest on tie) per pass, aiming for
            // the cap in a few passes instead of re-serializing per entry.
            let mut keys: Vec<(String, f64, u64)> = st
                .entries
                .iter()
                .map(|(k, v)| (k.clone(), v.score(now), v.last_seen))
                .collect();
            keys.sort_by(|a, b| {
                a.1.partial_cmp(&b.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then(a.2.cmp(&b.2))
            });
            let drop_n = (st.entries.len() / 10).max(1).min(st.entries.len());
            for (k, _, _) in keys.into_iter().take(drop_n) {
                st.entries.remove(&k);
            }
            data = serde_json::to_vec(&*st).unwrap_or_else(|_| b"{}".to_vec());
        }
        if let Some(p) = self.state_file.parent() {
            let _ = fs::create_dir_all(p);
        }
        let tmp = self.state_file.with_extension("json.tmp");
        if fs::write(&tmp, &data).is_ok() {
            let _ = fs::rename(&tmp, &self.state_file);
        }
    }

    pub fn chosen(&self) -> String {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .chosen
            .clone()
            .unwrap_or_default()
    }

    pub fn entries(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    pub fn cooldown_count(&self) -> usize {
        let now = unix_now();
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .values()
            .filter(|e| e.cooldown_until > now)
            .count()
    }

    pub fn health_json(&self, cap_bytes: u64, used_bytes: u64) -> serde_json::Value {
        let now = unix_now();
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cooldowns = st
            .entries
            .values()
            .filter(|e| e.cooldown_until > now)
            .count();
        json!({
            "chosen": st.chosen.clone().unwrap_or_default(),
            "cooldowns": cooldowns,
            "entries": st.entries.len(),
            "cap_bytes": cap_bytes,
            "used_bytes": used_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "jooony-adaptive-test-{}-{}-{}",
            tag,
            std::process::id(),
            unix_now()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn engine_in(dir: &PathBuf, cap: u64) -> AdaptiveEngine {
        let gov = governor::Governor {
            cpu_cores: 1,
            ram_total_mb: 1024,
            ram_free_mb: 512,
            disk_total_mb: 10_000,
            disk_free_mb: 5_000,
            tier: "mid",
            max_sessions: 8,
            max_buffers: 128,
            state_dir: dir.clone(),
            cap_bytes: cap,
        };
        AdaptiveEngine::load(&gov)
    }

    fn cands() -> Vec<(String, String)> {
        vec![
            ("tcp".to_string(), "balanced".to_string()),
            ("tcp".to_string(), "gaming".to_string()),
        ]
    }

    #[test]
    fn chooses_healthy_and_cools_failing() {
        let dir = tmp_dir("choose");
        let e = engine_in(&dir, governor::MEM_CAP_MIN_BYTES);
        let peer = "1.2.3.4:443";
        let cs = cands();
        // initial: first candidate (equal neutral scores)
        assert_eq!(e.choose(peer, &cs), cs[0]);
        // gaming gets successes, balanced fails repeatedly -> cooldown
        for _ in 0..3 {
            e.record(peer, "tcp", "balanced", Event::Timeout, None);
        }
        e.record(peer, "tcp", "gaming", Event::Ok, Some(40));
        assert_eq!(e.cooldown_count(), 1);
        assert_eq!(e.choose(peer, &cs), cs[1]);
        // when every candidate is cooled down it still re-probes one
        for _ in 0..3 {
            e.record(peer, "tcp", "gaming", Event::Reset, None);
        }
        let pick = e.choose(peer, &cs);
        assert!(cs.contains(&pick));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dead_drop_and_sharp_degrade_count() {
        let dir = tmp_dir("degrade");
        let e = engine_in(&dir, governor::MEM_CAP_MIN_BYTES);
        let peer = "p:1";
        for _ in 0..2 {
            e.record(peer, "tcp", "gaming", Event::DeadDrop, None);
        }
        assert_eq!(e.cooldown_count(), 0);
        e.record(peer, "tcp", "gaming", Event::DeadDrop, None);
        assert_eq!(e.cooldown_count(), 1);
        // sharp RTT degrade on an otherwise healthy route triggers a cooldown
        for _ in 0..3 {
            e.record("p2:1", "tcp", "balanced", Event::Ok, Some(20));
        }
        e.record("p2:1", "tcp", "balanced", Event::Ok, Some(500));
        assert_eq!(e.cooldown_count(), 2);
        let c = e.choose("p2:1", &cands());
        assert_eq!(c.1, "gaming");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persists_atomically_and_prunes_when_tight() {
        let dir = tmp_dir("persist");
        // Force the floor cap (1 MB) so pruning is exercised without huge writes.
        let e = engine_in(&dir, governor::MEM_CAP_MIN_BYTES);
        {
            let mut st = e.state.lock().unwrap();
            for i in 0..20_000u32 {
                let k = format!("10.0.{}.{}|tcp|balanced", i / 250, i % 250);
                st.entries.insert(
                    k,
                    Entry {
                        ok: i % 5,
                        fail: i % 7,
                        dead_drops: i % 3,
                        rtt_sum_ms: i as u64,
                        rtt_n: 1,
                        last_seen: i as u64,
                        ..Default::default()
                    },
                );
            }
            st.chosen = Some("tcp:balanced".into());
        }
        e.persist();
        let meta = fs::metadata(&e.state_file).unwrap();
        assert!(meta.len() >= 1024);
        assert!(meta.len() <= governor::MEM_CAP_MIN_BYTES + 4096, "state not bounded: {}", meta.len());
        assert!(e.entries() < 20_000, "low-value entries were not pruned");
        // Reload keeps valid JSON + chosen combo.
        let e2 = engine_in(&dir, governor::MEM_CAP_MIN_BYTES);
        assert_eq!(e2.chosen(), "tcp:balanced");
        let raw = fs::read(&e.state_file).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert!(parsed.get("entries").is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn health_fields_present() {
        let dir = tmp_dir("health");
        let e = engine_in(&dir, 15 * 1024 * 1024);
        e.record("p", "tcp", "gaming", Event::Ok, Some(12));
        let _ = e.choose("p", &cands());
        e.persist();
        let used = fs::metadata(&e.state_file).map(|m| m.len()).unwrap_or(0);
        let h = e.health_json(15 * 1024 * 1024, used);
        for k in ["chosen", "cooldowns", "entries", "cap_bytes", "used_bytes"] {
            assert!(h.get(k).is_some(), "adaptive health missing {k}");
        }
        assert!(h["entries"].as_u64().unwrap() >= 1);
        assert!(h["used_bytes"].as_u64().unwrap() > 0);
        assert!(h["used_bytes"].as_u64().unwrap() <= 15 * 1024 * 1024);
        let _ = fs::remove_dir_all(&dir);
    }
}
