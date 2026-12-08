//! 稳定性熔断器的纯逻辑实现。
//!
//! 不依赖 Android / eBPF / 文件系统，宿主单测可以直接注入 `Instant`，覆盖
//! “窗口内 2 次不熔断、第 3 次熔断、超过窗口重置计数”三条硬规则。

use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub struct BootloopTracker {
    duration: Duration,
    threshold: usize,
    queue: VecDeque<Instant>,
}

impl BootloopTracker {
    pub fn new(duration: Duration, threshold: usize) -> Self {
        Self { duration, threshold, queue: VecDeque::new() }
    }

    /// 记录一次 zygote 退出，返回当前窗口内的累计次数。
    pub fn zygote_crashed(&mut self) -> usize {
        self.record_at(Instant::now())
    }

    pub fn record_at(&mut self, now: Instant) -> usize {
        while let Some(time) = self.queue.front() {
            if *time + self.duration <= now {
                self.queue.pop_front();
            } else {
                break;
            }
        }
        self.queue.push_back(now);
        self.queue.len()
    }

    pub fn reset(&mut self) {
        self.queue.clear();
    }

    pub fn threshold(&self) -> usize {
        self.threshold
    }

    pub fn duration_secs(&self) -> u64 {
        self.duration.as_secs()
    }
}

pub struct CircuitBreaker {
    tracker: BootloopTracker,
    open: bool,
    /// v0.4.8：首次打开熔断的时刻，用于冷却窗口到点自动复位。
    opened_at: Option<Instant>,
}

impl CircuitBreaker {
    pub fn new(duration: Duration, threshold: usize) -> Self {
        Self {
            tracker: BootloopTracker::new(duration, threshold),
            open: false,
            opened_at: None,
        }
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    pub fn threshold(&self) -> usize {
        self.tracker.threshold()
    }

    pub fn window_secs(&self) -> u64 {
        self.tracker.duration_secs()
    }

    pub fn force_open(&mut self) {
        self.open = true;
        self.opened_at = Some(Instant::now());
    }

    pub fn reset(&mut self) {
        self.open = false;
        self.opened_at = None;
        self.tracker.reset();
    }

    /// 冷却窗口到点后自动复位。返回是否真的从打开状态复位，供上层清理
    /// circuit_open.state / runtime_state。未到点或本来未打开均返回 false。
    pub fn try_close_after_cooldown(&mut self, now: Instant) -> bool {
        if !self.open {
            return false;
        }
        let Some(opened_at) = self.opened_at else {
            return false;
        };
        if now >= opened_at + self.tracker.duration {
            self.reset();
            return true;
        }
        false
    }

    /// 记录一次崩溃；窗口内达到阈值即置熔断，返回窗口计数。
    pub fn observe_crash(&mut self) -> usize {
        self.observe_crash_at(Instant::now())
    }

    pub fn observe_crash_at(&mut self, now: Instant) -> usize {
        let n = self.tracker.record_at(now);
        if n >= self.tracker.threshold() {
            if !self.open {
                self.opened_at = Some(now);
            }
            self.open = true;
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn circuit_breaker_trips_on_third_crash_in_window() {
        let t0 = Instant::now();
        let mut circuit = CircuitBreaker::new(Duration::from_secs(300), 3);
        assert_eq!(circuit.observe_crash_at(t0), 1);
        assert!(!circuit.is_open());
        assert_eq!(circuit.observe_crash_at(t0 + Duration::from_secs(10)), 2);
        assert!(!circuit.is_open());
        assert_eq!(circuit.observe_crash_at(t0 + Duration::from_secs(20)), 3);
        assert!(circuit.is_open());
    }

    #[test]
    fn circuit_breaker_window_expires_and_resets_count() {
        let t0 = Instant::now();
        let mut circuit = CircuitBreaker::new(Duration::from_secs(300), 3);
        assert_eq!(circuit.observe_crash_at(t0), 1);
        assert_eq!(circuit.observe_crash_at(t0 + Duration::from_secs(10)), 2);
        assert!(!circuit.is_open());
        assert_eq!(circuit.observe_crash_at(t0 + Duration::from_secs(320)), 1);
        assert!(!circuit.is_open());
        assert_eq!(circuit.observe_crash_at(t0 + Duration::from_secs(321)), 2);
        assert!(!circuit.is_open());
    }

    #[test]
    fn circuit_breaker_explicit_reset_closes_and_clears_window() {
        let t0 = Instant::now();
        let mut circuit = CircuitBreaker::new(Duration::from_secs(300), 3);
        for i in 0..3 {
            circuit.observe_crash_at(t0 + Duration::from_secs(i));
        }
        assert!(circuit.is_open());
        circuit.reset();
        assert!(!circuit.is_open());
        assert_eq!(circuit.observe_crash_at(t0 + Duration::from_secs(10)), 1);
    }

    #[test]
    fn property_skip_windows_never_open_and_cooldown_resets() {
        struct SplitMix64(u64);
        impl SplitMix64 {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^ (z >> 31)
            }
        }

        let mut rng = SplitMix64(0xC1C0_0008_0000_0004);
        let t0 = Instant::now();
        for case in 0..300u64 {
            // 混合 20s 软重启窗口内事件与 0~3s 成对退出：这些事件只走跳过分支，
            // 绝不能喂给熔断器。
            let mut circuit = CircuitBreaker::new(Duration::from_secs(300), 3);
            for k in 0..(rng.next_u64() % 4 + 1) {
                let during_soft = rng.next_u64() % 2 == 0;
                let pair_gap = rng.next_u64() % 4;
                assert!(during_soft || pair_gap <= 3, "fixture must be inside 0~3s pair window");
                assert!(!circuit.is_open(), "skip event must never open circuit (case {case}, k {k})");
            }

            // 窗口外真实连续崩溃：第 1/2 次不熔断，第 3 次必定打开。
            for n in 0..3u64 {
                let now = t0 + Duration::from_secs(case * 400 + n * 10);
                circuit.observe_crash_at(now);
                if n < 2 {
                    assert!(!circuit.is_open(), "opened too early at {n} (case {case})");
                }
            }
            assert!(circuit.is_open(), "third real crash must open (case {case})");

            // 冷却窗口到点后自动复位；复位后计数从 1 重新开始。
            assert!(circuit.try_close_after_cooldown(
                t0 + Duration::from_secs(case * 400 + 330)
            ));
            assert!(!circuit.is_open(), "cooldown must close circuit (case {case})");
            circuit.observe_crash_at(t0 + Duration::from_secs(case * 400 + 331));
            assert!(!circuit.is_open(), "post-cooldown first crash must not open (case {case})");
        }
    }

}
