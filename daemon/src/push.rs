//! Self-learning push heartbeat scheduler for proxied FCM connections (ports 5228..=5230).
//!
//! When a CDN/proxy cuts an idle FCM stream after a consistent silence period (e.g. Cloudflare's ~125 s
//! XHTTP download timeout), the daemon arms a kernel `CLOCK_BOOTTIME_ALARM` timer to wake briefly from
//! Deep Sleep and ask Google Play Services for a real `MCS_HEARTBEAT` before the cutoff hits.

use std::collections::HashMap;
use std::mem;
use std::os::fd::{AsRawFd, OwnedFd};

use log::{debug, info};

use crate::android;
use crate::engine::{PUSH_ALARM, PUSH_EVENTS};
use crate::network::Kind;
use crate::sys::{self, Poll};

const MIN_CUTOFF_MS: u64 = 35_000;
const MAX_CUTOFF_MS: u64 = 1_200_000;
const MIN_INTERVAL_MS: u64 = 25_000;
const MAX_INTERVAL_MS: u64 = 900_000;
const MIN_MARGIN_MS: u64 = 12_000;
const MAX_UNANSWERED: u8 = 3;

type Key = (String, Option<Kind>);

fn interval_for(cutoff_ms: u64) -> u64 {
    (cutoff_ms * 85 / 100).min(cutoff_ms.saturating_sub(MIN_MARGIN_MS)).clamp(MIN_INTERVAL_MS, MAX_INTERVAL_MS)
}

#[derive(Default)]
struct Memory {
    candidate: Option<u64>,
    interval: Option<u64>,
}

struct Active {
    key: Key,
    heard: u64,
}

#[derive(Debug, PartialEq)]
enum Action {
    Arm(u64),
    Disarm,
}

#[derive(Debug, PartialEq)]
enum AlarmAction {
    FireAndArm(u64),
    ReArm(u64),
    Disarm,
}

#[derive(Default)]
struct Learner {
    generation: u64,
    learned: HashMap<Key, Memory>,
    active: Option<Active>,
    nudged: bool,
    unanswered: u8,
    disabled: bool,
}

fn base_tag(tag: &str) -> &str {
    tag.split('~').next().unwrap_or(tag)
}

impl Learner {
    fn next_generation(&mut self) -> (u64, bool) {
        self.generation += 1;
        self.active = None;
        let release = mem::take(&mut self.nudged);
        (self.generation, release)
    }

    fn reset_active(&mut self) -> bool {
        self.active = None;
        mem::take(&mut self.nudged)
    }

    fn on_heard(&mut self, generation: u64, tag: &str, kind: Option<Kind>, now_ms: u64) -> (Action, bool) {
        if generation != self.generation || self.disabled {
            return (Action::Disarm, false);
        }
        let key = (base_tag(tag).to_owned(), kind);
        let interval = self.learned.get(&key).and_then(|memory| memory.interval);
        self.active = Some(Active { key, heard: now_ms });
        let release = mem::take(&mut self.nudged);
        if release {
            self.unanswered = 0;
        }
        let action = interval.map_or(Action::Disarm, |interval| Action::Arm(now_ms.saturating_add(interval)));
        (action, release)
    }

    fn on_end(
        &mut self,
        generation: u64,
        tag: &str,
        kind: Option<Kind>,
        silent_ms: u64,
        from_server: bool,
        remaining: usize,
    ) -> Action {
        if generation != self.generation || self.disabled {
            return Action::Disarm;
        }
        if from_server && mem::take(&mut self.nudged) {
            self.unanswered = self.unanswered.saturating_add(1);
            if self.unanswered >= MAX_UNANSWERED {
                self.disabled = true;
                self.active = None;
                info!("push heartbeat disabled after {MAX_UNANSWERED} unanswered nudges");
                return Action::Disarm;
            }
        }
        if from_server && (MIN_CUTOFF_MS..=MAX_CUTOFF_MS).contains(&silent_ms) {
            let key = (base_tag(tag).to_owned(), kind);
            let server = key.0.clone();
            let proposed = interval_for(silent_ms);
            let memory = self.learned.entry(key).or_default();
            if let Some(current) = memory.interval {
                if proposed < current {
                    memory.interval = Some(proposed);
                    info!(
                        "push idle cutoff tightened to {}s for {server} ({kind:?}); heartbeat interval set to {}s",
                        silent_ms / 1000,
                        proposed / 1000
                    );
                }
            } else if let Some(prev) = memory.candidate {
                let (lo, hi) = (prev.min(silent_ms), prev.max(silent_ms));
                if lo * 3 >= hi * 2 {
                    let interval = interval_for(lo);
                    memory.interval = Some(interval);
                    memory.candidate = None;
                    info!(
                        "learned push idle cutoff ~{}s for {server} ({kind:?}); heartbeat interval set to {}s",
                        lo / 1000,
                        interval / 1000
                    );
                } else {
                    memory.candidate = Some(silent_ms);
                    debug!(
                        "observed push idle close at {}s for {server} ({kind:?}) (updating candidate)",
                        silent_ms / 1000
                    );
                }
            } else {
                memory.candidate = Some(silent_ms);
                debug!("observed push idle close at {}s for {server} ({kind:?})", silent_ms / 1000);
            }
        }
        if remaining == 0 {
            self.active = None;
            return Action::Disarm;
        }
        if let Some(active) = &self.active
            && let Some(interval) = self.learned.get(&active.key).and_then(|memory| memory.interval)
        {
            return Action::Arm(active.heard.saturating_add(interval));
        }
        Action::Disarm
    }

    fn on_alarm(&mut self, now_ms: u64) -> AlarmAction {
        if self.disabled {
            return AlarmAction::Disarm;
        }
        let Some(active) = &self.active else { return AlarmAction::Disarm };
        let Some(interval) = self.learned.get(&active.key).and_then(|memory| memory.interval) else {
            return AlarmAction::Disarm;
        };
        let due = active.heard.saturating_add(interval);
        if now_ms < due {
            return AlarmAction::ReArm(due);
        }
        if self.nudged {
            self.unanswered = self.unanswered.saturating_add(1);
            if self.unanswered >= MAX_UNANSWERED {
                self.disabled = true;
                self.nudged = false;
                self.active = None;
                info!("push heartbeat disabled after {MAX_UNANSWERED} unanswered nudges");
                return AlarmAction::Disarm;
            }
        }
        self.nudged = true;
        AlarmAction::FireAndArm(now_ms.saturating_add(interval))
    }
}

struct PushIo {
    rx: OwnedFd,
    tx: OwnedFd,
    alarm: OwnedFd,
}

pub struct Push {
    io: Option<PushIo>,
    learner: Learner,
}

impl Push {
    pub fn new(poll: &Poll, enabled: bool) -> Self {
        let io = enabled.then(|| open_io(poll)).flatten();
        Self { io, learner: Learner::default() }
    }

    pub fn next_channel(&mut self) -> Option<(OwnedFd, u64)> {
        let (generation, release) = self.learner.next_generation();
        if release {
            android::release_push_wake();
        }
        let io = self.io.as_ref()?;
        disarm(&io.alarm);
        let fd = io.tx.try_clone().ok()?;
        Some((fd, generation))
    }

    pub fn reset_active(&mut self) {
        if self.learner.reset_active() {
            android::release_push_wake();
        }
        if let Some(io) = &self.io {
            disarm(&io.alarm);
        }
    }

    pub fn hear_events(&mut self, kind: Option<Kind>) {
        let Some(io) = &self.io else { return };
        let mut buf = [0u8; 512];
        loop {
            let count =
                unsafe { libc::recv(io.rx.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
            if count <= 0 {
                break;
            }
            let Ok(text) = std::str::from_utf8(&buf[..count as usize]) else { continue };
            let mut parts = text.split_ascii_whitespace();
            let Some(event) = parts.next() else { continue };
            match event {
                "H" => {
                    let (Some(generation), Some(tag), Some(now_ms)) = (
                        parts.next().and_then(|s| s.parse().ok()),
                        parts.next(),
                        parts.next().and_then(|s| s.parse().ok()),
                    ) else {
                        continue;
                    };
                    let (action, release) = self.learner.on_heard(generation, tag, kind, now_ms);
                    if release {
                        android::release_push_wake();
                    }
                    apply(&io.alarm, action);
                }
                "E" => {
                    let (Some(generation), Some(tag), Some(silent_ms), Some(from_server), Some(remaining)) = (
                        parts.next().and_then(|s| s.parse().ok()),
                        parts.next(),
                        parts.next().and_then(|s| s.parse().ok()),
                        parts.next().and_then(|s| s.parse::<u8>().ok()).map(|v| v != 0),
                        parts.next().and_then(|s| s.parse().ok()),
                    ) else {
                        continue;
                    };
                    let action = self.learner.on_end(generation, tag, kind, silent_ms, from_server, remaining);
                    apply(&io.alarm, action);
                }
                _ => {}
            }
        }
    }

    pub fn hear_alarm(&mut self, active: bool) {
        let Some(io) = &self.io else { return };
        let mut ticks = 0u64;
        unsafe { libc::read(io.alarm.as_raw_fd(), (&raw mut ticks).cast(), size_of::<u64>()) };
        if !active {
            self.reset_active();
            return;
        }
        match self.learner.on_alarm(boot_ms()) {
            AlarmAction::FireAndArm(at) => {
                debug!("push heartbeat alarm fired; next alarm in {}s", at.saturating_sub(boot_ms()) / 1000);
                android::push_heartbeat();
                arm(&io.alarm, at);
            }
            AlarmAction::ReArm(at) => arm(&io.alarm, at),
            AlarmAction::Disarm => disarm(&io.alarm),
        }
    }
}

fn open_io(poll: &Poll) -> Option<PushIo> {
    let mut fds = [0 as libc::c_int; 2];
    let kind = libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    if let Err(e) = sys::check(unsafe { libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()) }) {
        debug!("push heartbeat socketpair unavailable: {e}");
        return None;
    }
    let rx = sys::owned(fds[0]).ok()?;
    let tx = sys::owned(fds[1]).ok()?;
    let flags = libc::TFD_NONBLOCK | libc::TFD_CLOEXEC;
    let alarm = match sys::owned(unsafe { libc::timerfd_create(libc::CLOCK_BOOTTIME_ALARM, flags) }) {
        Ok(fd) => fd,
        Err(e) => {
            debug!("push heartbeat CLOCK_BOOTTIME_ALARM unavailable: {e}");
            return None;
        }
    };
    if let Err(e) = poll.add(&rx, PUSH_EVENTS).and_then(|()| poll.add(&alarm, PUSH_ALARM)) {
        debug!("push heartbeat poll setup failed: {e}");
        return None;
    }
    Some(PushIo { rx, tx, alarm })
}

fn apply(alarm: &OwnedFd, action: Action) {
    match action {
        Action::Arm(at) if at > 0 => arm(alarm, at),
        _ => disarm(alarm),
    }
}

fn arm(alarm: &OwnedFd, at_ms: u64) {
    let mut spec: libc::itimerspec = unsafe { mem::zeroed() };
    spec.it_value.tv_sec = (at_ms / 1000) as _;
    spec.it_value.tv_nsec = ((at_ms % 1000) * 1_000_000) as _;
    unsafe { libc::timerfd_settime(alarm.as_raw_fd(), libc::TFD_TIMER_ABSTIME, &spec, std::ptr::null_mut()) };
}

fn disarm(alarm: &OwnedFd) {
    let spec: libc::itimerspec = unsafe { mem::zeroed() };
    unsafe { libc::timerfd_settime(alarm.as_raw_fd(), 0, &spec, std::ptr::null_mut()) };
}

fn boot_ms() -> u64 {
    let mut time: libc::timespec = unsafe { mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut time) };
    time.tv_sec as u64 * 1000 + time.tv_nsec as u64 / 1_000_000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_uses_85_percent_with_12s_margin() {
        assert_eq!(interval_for(125_000), 106_250);
        assert_eq!(interval_for(60_000), 48_000);
        assert_eq!(interval_for(35_000), 25_000);
        assert_eq!(interval_for(1_200_000), 900_000);
    }

    #[test]
    fn learns_after_two_consistent_server_closes_per_network() {
        let mut learner = Learner::default();
        let (generation, _) = learner.next_generation();
        let mobile = Some(Kind::Mobile);
        let wifi = Some(Kind::Wifi);
        assert_eq!(learner.on_heard(generation, "px-cf~1", mobile, 10_000), (Action::Disarm, false));
        assert_eq!(learner.on_end(generation, "px-cf~1", mobile, 125_000, true, 0), Action::Disarm);
        assert_eq!(learner.on_heard(generation, "px-cf~2", mobile, 140_000), (Action::Disarm, false));
        assert_eq!(learner.on_end(generation, "px-cf~2", mobile, 126_000, true, 0), Action::Disarm);
        // Learned 85% of 125s = 106_250ms on Mobile only.
        assert_eq!(learner.on_heard(generation, "px-cf~3", mobile, 270_000), (Action::Arm(376_250), false));
        assert_eq!(learner.on_heard(generation, "px-cf~3", wifi, 280_000), (Action::Disarm, false));
    }

    #[test]
    fn ignores_stale_generation_and_client_closes() {
        let mut learner = Learner::default();
        let (gen1, _) = learner.next_generation();
        let (gen2, _) = learner.next_generation();
        let mobile = Some(Kind::Mobile);
        assert_eq!(learner.on_heard(gen1, "px-cf", mobile, 10_000), (Action::Disarm, false));
        assert_eq!(learner.on_end(gen2, "px-cf", mobile, 125_000, false, 0), Action::Disarm);
        assert_eq!(learner.on_end(gen2, "px-cf", mobile, 125_000, false, 0), Action::Disarm);
        assert_eq!(learner.on_heard(gen2, "px-cf", mobile, 20_000), (Action::Disarm, false));
    }

    #[test]
    fn alarm_rearms_when_traffic_arrived_and_fires_when_silent() {
        let mut learner = Learner::default();
        let (generation, _) = learner.next_generation();
        let mobile = Some(Kind::Mobile);
        learner.on_end(generation, "px-cf", mobile, 120_000, true, 0);
        learner.on_end(generation, "px-cf", mobile, 120_000, true, 0);
        // 85% of 120s = 102s.
        assert_eq!(learner.on_heard(generation, "px-cf", mobile, 100_000), (Action::Arm(202_000), false));
        assert_eq!(learner.on_alarm(150_000), AlarmAction::ReArm(202_000));
        assert_eq!(learner.on_alarm(202_000), AlarmAction::FireAndArm(304_000));
        // Incoming ack releases wake lock and resets next alarm.
        assert_eq!(learner.on_heard(generation, "px-cf", mobile, 202_200), (Action::Arm(304_200), true));
    }

    #[test]
    fn disables_after_three_unanswered_nudges() {
        let mut learner = Learner::default();
        let (generation, _) = learner.next_generation();
        let mobile = Some(Kind::Mobile);
        learner.on_end(generation, "px-cf", mobile, 120_000, true, 0);
        learner.on_end(generation, "px-cf", mobile, 120_000, true, 0);
        learner.on_heard(generation, "px-cf", mobile, 100_000);
        assert_eq!(learner.on_alarm(202_000), AlarmAction::FireAndArm(304_000));
        assert_eq!(learner.on_alarm(304_000), AlarmAction::FireAndArm(406_000));
        assert_eq!(learner.on_alarm(406_000), AlarmAction::FireAndArm(508_000));
        assert_eq!(learner.on_alarm(508_000), AlarmAction::Disarm);
        assert_eq!(learner.on_heard(generation, "px-cf", mobile, 600_000), (Action::Disarm, false));
    }

    #[test]
    fn disables_after_three_unanswered_server_closes() {
        let mut learner = Learner::default();
        let (generation, _) = learner.next_generation();
        let mobile = Some(Kind::Mobile);
        learner.on_end(generation, "px-cf", mobile, 120_000, true, 0);
        learner.on_end(generation, "px-cf", mobile, 120_000, true, 0);
        for step in 0..3 {
            let base = step * 200_000;
            learner.on_heard(generation, "px-cf", mobile, base);
            assert!(matches!(learner.on_alarm(base + 102_000), AlarmAction::FireAndArm(_)));
            learner.on_end(generation, "px-cf", mobile, 120_000, true, 0);
        }
        assert_eq!(learner.on_heard(generation, "px-cf", mobile, 900_000), (Action::Disarm, false));
    }
}
