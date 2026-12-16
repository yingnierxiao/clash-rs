use std::sync::atomic::{AtomicUsize, Ordering};

// 每条 TCP 有两组 smoltcp 缓冲和两组应用环形缓冲。基础运行占用约 32 MiB，
// TCP 总预算限制为 8 MiB，为 QUIC、DNS、转发队列及系统开销保留空间。
pub const BUFFER_SIZE: usize = 32 * 1024;
pub const CONNECTION_LIMIT: usize = 64;
pub static TCP_BUDGET: Budget = Budget::new(CONNECTION_LIMIT);

pub struct Budget {
    capacity: usize,
    used: AtomicUsize,
    peak: AtomicUsize,
}

impl Budget {
    pub const fn new(capacity: usize) -> Self {
        Self {
            capacity,
            used: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
        }
    }

    pub fn try_acquire(&'static self) -> Option<Permit> {
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                (used < self.capacity).then_some(used + 1)
            })
            .ok()
            .map(|previous| {
                self.peak.fetch_max(previous + 1, Ordering::Relaxed);
                Permit(self)
            })
    }
}

// 随原生核心静态链接，由扩展的固定频率内存采样调用，不逐包输出日志。
#[cfg(target_os = "ios")]
#[unsafe(no_mangle)]
pub extern "C" fn hilinka_clash_tcp_connections() -> u32 {
    TCP_BUDGET.used.load(Ordering::Acquire) as u32
}

#[cfg(target_os = "ios")]
#[unsafe(no_mangle)]
pub extern "C" fn hilinka_clash_tcp_peak_connections() -> u32 {
    TCP_BUDGET.peak.load(Ordering::Relaxed) as u32
}

#[cfg(target_os = "ios")]
#[unsafe(no_mangle)]
pub extern "C" fn hilinka_clash_tcp_buffer_bytes() -> u64 {
    (TCP_BUDGET.used.load(Ordering::Acquire) * 4 * BUFFER_SIZE) as u64
}

pub struct Permit(&'static Budget);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.used.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tcp_allocations_stay_within_the_ios_buffer_budget() {
        let permits = (0..CONNECTION_LIMIT)
            .map(|_| TCP_BUDGET.try_acquire().unwrap())
            .collect::<Vec<_>>();
        assert!(TCP_BUDGET.try_acquire().is_none());
        assert_eq!(4 * BUFFER_SIZE * permits.len(), 8 * 1024 * 1024);
        drop(permits);
        assert!(TCP_BUDGET.try_acquire().is_some());
    }
    #[test]
    fn connection_capacity_is_released_after_the_last_handle() {
        static BUDGET: Budget = Budget::new(1);
        let handle = std::sync::Arc::new(BUDGET.try_acquire().unwrap());
        let live_socket = handle.clone();
        drop(handle);
        assert!(BUDGET.try_acquire().is_none());
        drop(live_socket);
        assert!(BUDGET.try_acquire().is_some());
    }

    #[test]
    fn peak_connections_survive_release_and_capacity_rejection() {
        static BUDGET: Budget = Budget::new(2);
        let first = BUDGET.try_acquire().unwrap();
        let second = BUDGET.try_acquire().unwrap();
        assert!(BUDGET.try_acquire().is_none());
        drop(first);
        drop(second);
        assert_eq!(BUDGET.used.load(Ordering::Acquire), 0);
        assert_eq!(BUDGET.peak.load(Ordering::Relaxed), 2);
    }
}
