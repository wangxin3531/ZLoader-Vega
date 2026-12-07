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
}

impl CircuitBreaker {
    pub fn new(duration: Duration, threshold: usize) -> Self {
        Self { tracker: BootloopTracker::new(duration, threshold), open: false }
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
    }

    pub fn reset(&mut self) {
        self.open = false;
        self.tracker.reset();
    }

    /// 记录一次崩溃；窗口内达到阈值即置熔断，返回窗口计数。
    pub fn observe_crash(&mut self) -> usize {
        self.observe_crash_at(Instant::now())
    }

    pub fn observe_crash_at(&mut self, now: Instant) -> usize {
        let n = self.tracker.record_at(now);
        if n >= self.tracker.threshold() {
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
}
