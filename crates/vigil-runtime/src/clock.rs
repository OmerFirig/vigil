// SPDX-License-Identifier: Apache-2.0
//! Event age without the time the machine slept.
//!
//! Events carry CLOCK_BOOTTIME, which keeps running while the machine is
//! suspended. An event recorded just before a suspend and read just after
//! the resume is hours old on that clock although nothing lagged.
//! CLOCK_MONOTONIC stops during suspend, so the difference between the two
//! clocks grows by exactly the time slept.

/// Suspends remembered: enough for any backlog that is still being read.
const KEEP: usize = 16;
/// Clock reads are not atomic: smaller growth is not a suspend.
const MIN_SLEEP_NS: u64 = 50_000_000;

fn read_clock(id: libc::clockid_t) -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: valid pointer to a timespec.
    unsafe { libc::clock_gettime(id, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// CLOCK_BOOTTIME now, in nanoseconds (the clock of `Event::boot_ns`).
pub fn boottime_ns() -> u64 {
    read_clock(libc::CLOCK_BOOTTIME)
}

/// Measures how old events are, leaving out suspends.
pub struct AwakeClock {
    /// Boot time minus monotonic time at the last look.
    offset_ns: u64,
    now_ns: u64,
    /// (boot time at which the resume was noticed, time slept).
    sleeps: Vec<(u64, u64)>,
}

impl AwakeClock {
    pub fn start() -> Self {
        let boot = boottime_ns();
        Self::starting_at(boot, read_clock(libc::CLOCK_MONOTONIC))
    }

    pub fn starting_at(boot_ns: u64, mono_ns: u64) -> Self {
        AwakeClock { offset_ns: boot_ns.saturating_sub(mono_ns), now_ns: boot_ns, sleeps: Vec::new() }
    }

    /// Reads both clocks; call before `age_ns`. Returns the boot time.
    pub fn tick(&mut self) -> u64 {
        let boot = boottime_ns();
        self.tick_at(boot, read_clock(libc::CLOCK_MONOTONIC));
        boot
    }

    pub fn tick_at(&mut self, boot_ns: u64, mono_ns: u64) {
        let offset = boot_ns.saturating_sub(mono_ns);
        let slept = offset.saturating_sub(self.offset_ns);
        if slept >= MIN_SLEEP_NS {
            self.offset_ns = offset;
            self.sleeps.push((boot_ns, slept));
            if self.sleeps.len() > KEEP {
                self.sleeps.remove(0);
            }
        }
        self.now_ns = boot_ns;
    }

    /// Time the machine was awake since an event at `event_boot_ns`.
    pub fn age_ns(&self, event_boot_ns: u64) -> u64 {
        let slept: u64 = self.sleeps.iter().filter(|(resumed, _)| *resumed > event_boot_ns).map(|(_, s)| s).sum();
        self.now_ns.saturating_sub(event_boot_ns).saturating_sub(slept)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000_000;

    #[test]
    fn a_suspend_is_not_lag() {
        // Host, 2026-12-18: 19 minutes asleep raised "sensor_lag 1140000 ms".
        let mut c = AwakeClock::starting_at(100 * S, 100 * S);
        let queued = [99 * S, 100 * S];
        c.tick_at(1241 * S, 101 * S); // slept 1140 s
        assert_eq!(c.age_ns(queued[0]), 2 * S);
        // The rest of the backlog is read a moment later: still not lag.
        c.tick_at(1242 * S, 102 * S);
        assert_eq!(c.age_ns(queued[1]), 2 * S);
    }

    #[test]
    fn real_lag_after_a_resume_still_counts() {
        let mut c = AwakeClock::starting_at(100 * S, 100 * S);
        c.tick_at(1240 * S, 100 * S);
        c.tick_at(1250 * S, 110 * S);
        assert_eq!(c.age_ns(1241 * S), 9 * S);
        assert_eq!(c.age_ns(1260 * S), 0, "clock skew is not lag");
    }

    #[test]
    fn several_suspends_add_up() {
        let mut c = AwakeClock::starting_at(0, 0);
        c.tick_at(101 * S, S);
        c.tick_at(302 * S, 2 * S);
        assert_eq!(c.age_ns(0), 2 * S);
        for i in 0..40u64 {
            c.tick_at((400 + i * 100) * S, 3 * S);
        }
        assert!(c.sleeps.len() <= KEEP);
    }
}
