//! Resource Governor: measures host CPU/RAM/disk at startup and derives
//! bounded runtime limits plus the dynamic cap for the adaptive learning
//! state (1 MB tight disk .. 15 MB spacious disk). Linux only, no heavy crates.

use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

pub const MEM_CAP_MAX_BYTES: u64 = 15 * 1024 * 1024;
pub const MEM_CAP_MIN_BYTES: u64 = 1 * 1024 * 1024;
/// Below this much free disk the adaptive state is pruned to the floor cap.
pub const SAFE_DISK_MARGIN_MB: u64 = 256;
pub const STATE_FILE: &str = "adaptive-state.json";

#[derive(Debug, Clone)]
pub struct Governor {
    pub cpu_cores: usize,
    pub ram_total_mb: u64,
    pub ram_free_mb: u64,
    pub disk_total_mb: u64,
    pub disk_free_mb: u64,
    pub tier: &'static str,
    pub max_sessions: usize,
    pub max_buffers: usize,
    pub state_dir: PathBuf,
    pub cap_bytes: u64,
}

impl Governor {
    pub fn measure(state_dir: &str) -> Self {
        let dir = resolve_state_dir(state_dir);
        let _ = fs::create_dir_all(&dir);
        let cpu_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let (ram_total_mb, ram_free_mb) = read_meminfo();
        let (disk_total_mb, disk_free_mb) = statvfs_mb(&dir).unwrap_or((0, 0));
        let tier = tier_for(ram_free_mb);
        let max_sessions = max_sessions_for(tier);
        let cap_bytes = mem_cap_for_free_mb(disk_free_mb);
        Governor {
            cpu_cores,
            ram_total_mb,
            ram_free_mb,
            disk_total_mb,
            disk_free_mb,
            tier,
            max_sessions,
            max_buffers: max_sessions.saturating_mul(16),
            state_dir: dir,
            cap_bytes,
        }
    }

    pub fn state_file(&self) -> PathBuf {
        self.state_dir.join(STATE_FILE)
    }

    /// Bytes currently used by the adaptive learning state on disk.
    pub fn mem_used_bytes(&self) -> u64 {
        fs::metadata(self.state_file()).map(|m| m.len()).unwrap_or(0)
    }

    /// Dynamic cap: the smaller of the startup cap and what current free disk allows.
    pub fn mem_cap_bytes(&self) -> u64 {
        let free = disk_free_mb(&self.state_dir.to_string_lossy());
        let cap = if free > 0 {
            self.cap_bytes.min(mem_cap_for_free_mb(free))
        } else {
            self.cap_bytes
        };
        cap.max(MEM_CAP_MIN_BYTES).min(MEM_CAP_MAX_BYTES)
    }

    /// Clamp a requested hourly ratio-fill cap (MB) by RAM/disk tier.
    pub fn ratio_cap_mb_per_hour(&self, requested: u64) -> u64 {
        let tier_cap = match self.tier {
            "low" => 25,
            "mid" => 50,
            _ => 100,
        };
        requested.max(1).min(tier_cap)
    }

    /// Health view of the governor; refreshes free RAM/disk before reporting.
    pub fn health_json(&self) -> serde_json::Value {
        let (_, ram_free_now) = read_meminfo();
        let (_, disk_free_now) = statvfs_mb(&self.state_dir).unwrap_or((self.disk_total_mb, self.disk_free_mb));
        let ram_free = if ram_free_now > 0 { ram_free_now } else { self.ram_free_mb };
        let disk_free = if disk_free_now > 0 { disk_free_now } else { self.disk_free_mb };
        let tier = tier_for(ram_free);
        let cap = self.mem_cap_bytes();
        json!({
            "cpu_cores": self.cpu_cores,
            "ram_free_mb": ram_free,
            "disk_free_mb": disk_free,
            "mem_cap_bytes": cap,
            "mem_used_bytes": self.mem_used_bytes(),
            "tier": tier,
            "max_sessions": max_sessions_for(tier),
            "max_buffers": max_sessions_for(tier).saturating_mul(16),
            "ram_total_mb": self.ram_total_mb,
            "disk_total_mb": self.disk_total_mb,
        })
    }
}

pub fn tier_for(ram_free_mb: u64) -> &'static str {
    if ram_free_mb < 256 {
        "low"
    } else if ram_free_mb < 1024 {
        "mid"
    } else {
        "high"
    }
}

/// Bounded runtime limits scaled to the RAM tier. Kept >= 4 sessions so the
/// four manual profiles are never altered on low-RAM hosts.
pub fn max_sessions_for(tier: &str) -> usize {
    match tier {
        "low" => 4,
        "mid" => 8,
        _ => 16,
    }
}

/// Dynamic learning-memory disk cap: full 15 MB on spacious disks, scaled
/// down to 1-3 MB when free space is tight.
pub fn mem_cap_for_free_mb(free_mb: u64) -> u64 {
    let mb: u64 = if free_mb >= 2048 {
        15
    } else if free_mb >= 1024 {
        8
    } else if free_mb >= 512 {
        5
    } else if free_mb >= 256 {
        3
    } else if free_mb >= 128 {
        2
    } else {
        1
    };
    mb * 1024 * 1024
}

pub fn resolve_state_dir(raw: &str) -> PathBuf {
    let s = raw.trim();
    if !s.is_empty() {
        return PathBuf::from(s);
    }
    if let Ok(env) = std::env::var("JOOONY_STATE_DIR") {
        if !env.trim().is_empty() {
            return PathBuf::from(env.trim());
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Parse /proc/meminfo into (total_mb, available_mb). MemAvailable falls back
/// to MemFree on very old kernels.
pub fn parse_meminfo(txt: &str) -> (u64, u64) {
    let (mut total_kb, mut avail_kb, mut free_kb) = (0u64, 0u64, 0u64);
    for line in txt.lines() {
        let mut it = line.split_whitespace();
        let key = it.next().unwrap_or("");
        let val: u64 = it.next().and_then(|v| v.parse().ok()).unwrap_or(0);
        match key {
            "MemTotal:" => total_kb = val,
            "MemAvailable:" => avail_kb = val,
            "MemFree:" => free_kb = val,
            _ => {}
        }
    }
    if avail_kb == 0 {
        avail_kb = free_kb;
    }
    (total_kb / 1024, avail_kb / 1024)
}

fn read_meminfo() -> (u64, u64) {
    fs::read_to_string("/proc/meminfo")
        .map(|s| parse_meminfo(&s))
        .unwrap_or((0, 0))
}

#[cfg(unix)]
fn statvfs_mb(path: &Path) -> Option<(u64, u64)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c.as_ptr(), &mut st) };
    if rc != 0 {
        return None;
    }
    let fr = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    let total = (st.f_blocks as u64).saturating_mul(fr) / (1024 * 1024);
    let free = (st.f_bavail as u64).saturating_mul(fr) / (1024 * 1024);
    Some((total, free))
}

#[cfg(not(unix))]
fn statvfs_mb(_path: &Path) -> Option<(u64, u64)> {
    None
}

pub fn disk_free_mb(state_dir: &str) -> u64 {
    let dir = resolve_state_dir(state_dir);
    statvfs_mb(&dir).map(|(_, free)| free).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meminfo_parsing() {
        let sample = "MemTotal:        960000 kB\nMemFree:          50000 kB\nMemAvailable:    300000 kB\n";
        assert_eq!(parse_meminfo(sample), (937, 292));
        let old = "MemTotal: 2097152 kB\nMemFree: 524288 kB\n";
        assert_eq!(parse_meminfo(old), (2048, 512));
    }

    #[test]
    fn cap_scales_with_free_disk() {
        assert_eq!(mem_cap_for_free_mb(50_000), 15 * 1024 * 1024);
        assert_eq!(mem_cap_for_free_mb(2048), 15 * 1024 * 1024);
        assert!(mem_cap_for_free_mb(300) <= 3 * 1024 * 1024);
        assert!(mem_cap_for_free_mb(300) >= 1024 * 1024);
        assert_eq!(mem_cap_for_free_mb(0), 1024 * 1024);
        for free in [0, 100, 200, 300, 600, 2000, 100_000] {
            let c = mem_cap_for_free_mb(free);
            assert!(c >= MEM_CAP_MIN_BYTES && c <= MEM_CAP_MAX_BYTES);
        }
    }

    #[test]
    fn tiers_and_limits() {
        assert_eq!(tier_for(100), "low");
        assert_eq!(tier_for(500), "mid");
        assert_eq!(tier_for(4096), "high");
        for t in ["low", "mid", "high"] {
            assert!(max_sessions_for(t) >= 4);
        }
    }

    #[test]
    fn measure_real_host_is_sane() {
        let g = Governor::measure("");
        assert!(g.cpu_cores >= 1);
        assert!(g.ram_total_mb > 0);
        assert!(g.ram_free_mb > 0);
        assert!(g.disk_total_mb > 0);
        assert!(g.disk_free_mb > 0);
        let cap = g.mem_cap_bytes();
        assert!(cap >= MEM_CAP_MIN_BYTES && cap <= MEM_CAP_MAX_BYTES);
        let h = g.health_json();
        for k in [
            "cpu_cores",
            "ram_free_mb",
            "disk_free_mb",
            "mem_cap_bytes",
            "mem_used_bytes",
            "tier",
        ] {
            assert!(h.get(k).is_some(), "governor health missing {k}");
        }
    }
}
