//! Optional traffic-ratio balancer (OFF by default).
//!
//! Entry tracks tunnel tx (upload) / rx (download). When enabled, once per
//! tick it tops up rx with bounded in-tunnel fill traffic (port 0 stream to the
//! exit) until rx >= tx * target_rx_ratio, never exceeding the hourly cap
//! clamped by the Resource Governor. It only shapes the datacenter traffic
//! ratio; it cannot remove the real user download bytes from the wire.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::governor::Governor;

pub const DEFAULT_TARGET_RX_RATIO: f64 = 1.0;
pub const DEFAULT_CAP_MB_PER_HOUR: u64 = 25;
/// Per-tick fill chunk keeps bursts small and leaves room for interactive
/// streams sharing the lanes.
pub const MAX_FILL_PER_TICK: u64 = 256 * 1024;

pub fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub struct RatioBalancer {
    pub enabled: bool,
    pub target_rx_ratio: f64,
    pub cap_mb_per_hour: u64,
    hour_index: u64,
    used_bytes_hour: u64,
    filled_bytes: u64,
}

impl RatioBalancer {
    pub fn new(enabled: bool, target_rx_ratio: f64, cap_mb_per_hour: u64, gov: &Governor) -> Self {
        let target = if target_rx_ratio.is_finite() && target_rx_ratio > 0.0 {
            target_rx_ratio.min(10.0)
        } else {
            DEFAULT_TARGET_RX_RATIO
        };
        let cap_mb = gov.ratio_cap_mb_per_hour(cap_mb_per_hour);
        RatioBalancer {
            enabled,
            target_rx_ratio: target,
            cap_mb_per_hour: cap_mb,
            hour_index: now_s() / 3600,
            used_bytes_hour: 0,
            filled_bytes: 0,
        }
    }

    pub fn cap_bytes_hour(&self) -> u64 {
        self.cap_mb_per_hour.saturating_mul(1024 * 1024)
    }

    fn roll_window(&mut self, now_s: u64) {
        let h = now_s / 3600;
        if h != self.hour_index {
            self.hour_index = h;
            self.used_bytes_hour = 0;
        }
    }

    /// Bytes of fill the entry should request now. Call `record_fill` with the
    /// bytes actually transferred before calling again (strict cap bound).
    pub fn needed_fill(&mut self, tx: u64, rx: u64, now_s: u64) -> u64 {
        self.roll_window(now_s);
        if !self.enabled {
            return 0;
        }
        let want = ((tx as f64) * self.target_rx_ratio).ceil() as u64;
        let deficit = want.saturating_sub(rx);
        let remaining = self.cap_bytes_hour().saturating_sub(self.used_bytes_hour);
        deficit.min(remaining).min(MAX_FILL_PER_TICK)
    }

    pub fn record_fill(&mut self, bytes: u64) {
        self.used_bytes_hour = self.used_bytes_hour.saturating_add(bytes);
        self.filled_bytes = self.filled_bytes.saturating_add(bytes);
    }

    pub fn used_bytes_hour(&self) -> u64 {
        self.used_bytes_hour
    }

    pub fn health_json(&self, tx: u64, rx: u64) -> serde_json::Value {
        serde_json::json!({
            "enabled": self.enabled,
            "target_rx_ratio": self.target_rx_ratio,
            "cap_mb_per_hour": self.cap_mb_per_hour,
            "cap_bytes_hour": self.cap_bytes_hour(),
            "used_bytes_hour": self.used_bytes_hour,
            "filled_bytes": self.filled_bytes,
            "tx_bytes": tx,
            "rx_bytes": rx,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_by_default_never_fills() {
        let gov = Governor::measure("");
        let mut b = RatioBalancer::new(false, 1.0, 25, &gov);
        assert_eq!(b.needed_fill(10_000_000, 0, 1_000), 0);
        assert_eq!(b.used_bytes_hour(), 0);
    }

    #[test]
    fn fills_deficit_up_to_hourly_cap_and_resets_next_hour() {
        let gov = Governor::measure("");
        let mut b = RatioBalancer::new(true, 2.0, 1, &gov);
        // governor may clamp lower on a tiny tier, never higher than requested
        assert!(b.cap_mb_per_hour <= 1);
        let cap = b.cap_bytes_hour();
        assert!(cap > 0);
        let t0 = 3600 * 10 + 5;
        let mut filled = 0u64;
        let mut rx = 0u64;
        let tx = 8 * 1024 * 1024;
        for _ in 0..1000 {
            let need = b.needed_fill(tx, rx, t0);
            if need == 0 {
                break;
            }
            assert!(need <= MAX_FILL_PER_TICK);
            b.record_fill(need);
            filled += need;
            rx += need;
        }
        assert_eq!(filled, cap, "must stop exactly at the hourly cap");
        assert!(b.needed_fill(tx, rx, t0) == 0, "cap not enforced");
        // next hour budget refreshed
        let t1 = 3600 * 11 + 5;
        let need = b.needed_fill(tx, rx, t1);
        assert!(need > 0, "hourly cap did not reset");
        // ratio reached (rx >= tx * target) -> nothing more needed
        let mut b2 = RatioBalancer::new(true, 1.0, 100, &gov);
        assert_eq!(b2.needed_fill(1000, 1000, t0), 0);
        assert!(b2.needed_fill(2000, 1000, t0) > 0);
    }

    #[test]
    fn governor_clamps_requested_cap() {
        let gov = Governor::measure("");
        assert!(gov.ratio_cap_mb_per_hour(1000) <= 100);
        assert!(gov.ratio_cap_mb_per_hour(0) >= 1);
        let b = RatioBalancer::new(true, 1.0, 9999, &gov);
        assert!(b.cap_mb_per_hour <= 100);
    }
}
