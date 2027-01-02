//! Self-learning push heartbeat scheduler for proxied FCM connections (ports 5228..=5230).
//!
//! When a CDN/proxy cuts an idle FCM stream after a consistent silence period (e.g. Cloudflare's ~125 s
//! XHTTP download timeout), the daemon arms a kernel `CLOCK_BOOTTIME_ALARM` timer to wake briefly from
//! Deep Sleep and ask Google Play Services for a real `MCS_HEARTBEAT` before the cutoff hits.

use std::collections::HashMap;
use std::mem;
use std::os::fd::{AsRawFd, OwnedFd};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use log::{debug, info};

use crate::android;
use crate::engine::{PUSH_ALARM, PUSH_EVENTS};
use crate::network::Kind;
use crate::state::StoredPush;
use crate::sys::{self, Poll};

/// Runtime A/B toggle for testing CDN fixes without daemon push heartbeats.
fn push_disabled() -> bool {
    std::path::Path::new("/data/adb/xes2ray/no_push").exists()
}

const MIN_CUTOFF_MS: u64 = 35_000;
const MAX_CUTOFF_MS: u64 = 1_200_000;
const MIN_INTERVAL_MS: u64 = 25_000;
const MAX_INTERVAL_MS: u64 = 900_000;
const MIN_MARGIN_MS: u64 = 12_000;
const MAX_UNANSWERED: u8 = 3;
const COOLDOWNS: [u64; 3] = [900_000, 3_600_000, 14_400_000];
const INIT_PROBE_AFTER: u16 = 12;
const MAX_PROBE_AFTER: u16 = 192;
const MAX_STORED: usize = 64;
const STALE_SECS: u64 = 30 * 86_400;
const MIN_WAKE_MS: u64 = 3_000;
const MAX_WAKE_MS: u64 = 8_000;
/// Timeout to check whether a nudge actually produced server/client traffic (matches microG).
const ACK_TIMEOUT_MS: u64 = 90_000;
/// Non-waking retry delays (seconds) when Google Play Services is not ready at boot: 1m, 5m, 15m, then hourly.
const INIT_RETRY_SECS: [u64; 4] = [60, 300, 900, 3_600];

fn next_init_delay(attempts: u8) -> Duration {
    Duration::from_secs(INIT_RETRY_SECS[usize::from(attempts).min(INIT_RETRY_SECS.len() - 1)])
}

type Key = (String, Option<Kind>);

fn interval_for(cutoff_ms: u64) -> u64 {
    (cutoff_ms * 85 / 100).min(cutoff_ms.saturating_sub(MIN_MARGIN_MS)).clamp(MIN_INTERVAL_MS, MAX_INTERVAL_MS)
}

fn unix_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

#[derive(Default)]
struct Memory {
    candidate: Option<u64>,
    tighten_candidate: Option<u64>,
    interval: Option<u64>,
    ceiling: Option<u64>,
    clean_cycles: u16,
    probe_after: u16,
    last_probe_from: Option<u64>,
    updated_s: u64,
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
    nudged_at: Option<u64>,
    ack_ewma_ms: u64,
    unanswered: u8,
    cooldown_until: u64,
    cooldown_level: u8,
    dirty: bool,
}

fn base_tag(tag: &str) -> &str {
    tag.split('~').next().unwrap_or(tag)
}

impl Learner {
    fn next_generation(&mut self) -> (u64, bool) {
        self.generation += 1;
        self.active = None;
        self.cooldown_until = 0;
        self.cooldown_level = 0;
        self.unanswered = 0;
        self.nudged_at = None;
        let release = mem::take(&mut self.nudged);
        (self.generation, release)
    }

    fn reset_active(&mut self) -> bool {
        self.active = None;
        self.nudged_at = None;
        mem::take(&mut self.nudged)
    }

    fn on_network_change(&mut self) -> bool {
        self.active = None;
        self.cooldown_until = 0;
        self.cooldown_level = 0;
        self.unanswered = 0;
        self.nudged_at = None;
        mem::take(&mut self.nudged)
    }

    fn wake_timeout_ms(&self) -> u64 {
        if self.ack_ewma_ms == 0 { MIN_WAKE_MS } else { (self.ack_ewma_ms * 5 / 2).clamp(MIN_WAKE_MS, MAX_WAKE_MS) }
    }

    fn enter_cooldown(&mut self, now_ms: u64) {
        let pause = COOLDOWNS[usize::from(self.cooldown_level.min(2))];
        self.cooldown_until = now_ms.saturating_add(pause);
        self.cooldown_level = (self.cooldown_level + 1).min(2);
        self.unanswered = 0;
        self.nudged = false;
        self.nudged_at = None;
        self.active = None;
        info!("push heartbeat paused for {}m after {MAX_UNANSWERED} unanswered nudges", pause / 60_000);
    }

    fn on_heard(&mut self, generation: u64, tag: &str, kind: Option<Kind>, now_ms: u64) -> (Action, bool) {
        if generation != self.generation || now_ms < self.cooldown_until {
            return (Action::Disarm, false);
        }
        let key = (base_tag(tag).to_owned(), kind);
        self.active = Some(Active { key: key.clone(), heard: now_ms });
        let release = mem::take(&mut self.nudged);
        if release {
            self.unanswered = 0;
            self.cooldown_until = 0;
            self.cooldown_level = 0;
            if let Some(sent) = self.nudged_at.take() {
                let rtt = now_ms.saturating_sub(sent);
                if rtt <= 15_000 {
                    self.ack_ewma_ms =
                        if self.ack_ewma_ms == 0 { rtt.max(1) } else { (self.ack_ewma_ms * 3 + rtt) / 4 };
                }
            }
            if let Some(memory) = self.learned.get_mut(&key) {
                memory.tighten_candidate = None;
                memory.clean_cycles = memory.clean_cycles.saturating_add(1);
                if let Some(cur) = memory.interval {
                    let target = memory.probe_after.max(INIT_PROBE_AFTER);
                    if memory.clean_cycles >= target && cur < MAX_INTERVAL_MS {
                        let mut next = (cur * 115 / 100).min(MAX_INTERVAL_MS);
                        if let Some(ceil) = memory.ceiling
                            && next >= ceil
                        {
                            next = if ceil > cur + 10_000 { (cur + ceil) / 2 } else { cur };
                        }
                        if next > cur {
                            memory.last_probe_from = Some(cur);
                            memory.interval = Some(next);
                            memory.clean_cycles = 0;
                            memory.updated_s = unix_secs();
                            self.dirty = true;
                            debug!(
                                "probing push heartbeat upward for {} ({kind:?}): {}s -> {}s",
                                key.0,
                                cur / 1000,
                                next / 1000
                            );
                        }
                    }
                }
            }
        }
        let interval = self.learned.get(&key).and_then(|memory| memory.interval);
        let action = interval.map_or(Action::Disarm, |interval| Action::Arm(now_ms.saturating_add(interval)));
        (action, release)
    }

    #[allow(clippy::too_many_arguments)]
    fn on_end(
        &mut self,
        generation: u64,
        tag: &str,
        kind: Option<Kind>,
        silent_ms: u64,
        from_server: bool,
        remaining: usize,
        now_ms: u64,
    ) -> Action {
        if generation != self.generation || now_ms < self.cooldown_until {
            return Action::Disarm;
        }
        if from_server && mem::take(&mut self.nudged) {
            self.nudged_at = None;
            self.unanswered = self.unanswered.saturating_add(1);
            if self.unanswered >= MAX_UNANSWERED {
                self.enter_cooldown(now_ms);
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
                    if let Some(prev) = memory.last_probe_from.take() {
                        let reverted = prev.min(proposed);
                        memory.ceiling = Some(current);
                        memory.interval = Some(reverted);
                        memory.probe_after = (memory.probe_after.max(INIT_PROBE_AFTER) * 2).min(MAX_PROBE_AFTER);
                        memory.clean_cycles = 0;
                        memory.tighten_candidate = None;
                        memory.updated_s = unix_secs();
                        self.dirty = true;
                        info!(
                            "push probe relapsed at {}s for {server} ({kind:?}); reverted to {}s (next probe after {} cycles)",
                            silent_ms / 1000,
                            reverted / 1000,
                            memory.probe_after
                        );
                    } else if let Some(prev_short) = memory.tighten_candidate {
                        let (lo, hi) = (prev_short.min(silent_ms), prev_short.max(silent_ms));
                        if lo * 3 >= hi * 2 {
                            let interval = interval_for(lo);
                            memory.interval = Some(interval);
                            memory.tighten_candidate = None;
                            memory.clean_cycles = 0;
                            memory.updated_s = unix_secs();
                            self.dirty = true;
                            info!(
                                "push idle cutoff tightened to {}s for {server} ({kind:?}); heartbeat interval set to {}s",
                                lo / 1000,
                                interval / 1000
                            );
                        } else {
                            memory.tighten_candidate = Some(silent_ms);
                        }
                    } else {
                        memory.tighten_candidate = Some(silent_ms);
                        debug!(
                            "observed shorter push close at {}s for {server} ({kind:?}); awaiting confirmation",
                            silent_ms / 1000
                        );
                    }
                }
            } else if let Some(prev) = memory.candidate {
                let (lo, hi) = (prev.min(silent_ms), prev.max(silent_ms));
                if lo * 3 >= hi * 2 {
                    let interval = interval_for(lo);
                    memory.interval = Some(interval);
                    memory.candidate = None;
                    memory.probe_after = INIT_PROBE_AFTER;
                    memory.updated_s = unix_secs();
                    self.dirty = true;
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

    fn is_due(&self, now_ms: u64) -> bool {
        if now_ms < self.cooldown_until {
            return false;
        }
        let Some(active) = &self.active else { return false };
        let Some(interval) = self.learned.get(&active.key).and_then(|memory| memory.interval) else {
            return false;
        };
        now_ms >= active.heard.saturating_add(interval)
    }

    fn on_alarm_checked(&mut self, now_ms: u64, defer: bool) -> (AlarmAction, bool) {
        if now_ms < self.cooldown_until {
            return (AlarmAction::Disarm, false);
        }
        let Some(active) = &self.active else { return (AlarmAction::Disarm, false) };
        let Some(interval) = self.learned.get(&active.key).and_then(|memory| memory.interval) else {
            return (AlarmAction::Disarm, false);
        };
        let due = active.heard.saturating_add(interval);
        if now_ms < due {
            return (AlarmAction::ReArm(due), false);
        }
        if defer {
            let release = mem::take(&mut self.nudged);
            self.nudged_at = None;
            return (AlarmAction::ReArm(now_ms.saturating_add(interval)), release);
        }
        if self.nudged {
            self.unanswered = self.unanswered.saturating_add(1);
            if self.unanswered >= MAX_UNANSWERED {
                self.enter_cooldown(now_ms);
                return (AlarmAction::Disarm, false);
            }
        }
        self.nudged = true;
        self.nudged_at = Some(now_ms);
        (AlarmAction::FireAndArm(now_ms.saturating_add(interval.min(ACK_TIMEOUT_MS))), false)
    }

    #[cfg(test)]
    fn on_alarm(&mut self, now_ms: u64) -> AlarmAction {
        self.on_alarm_checked(now_ms, false).0
    }

    fn load(&mut self, stored: &[StoredPush], now_s: u64) {
        for entry in stored {
            if entry.updated_s > 0 && now_s.saturating_sub(entry.updated_s) > STALE_SECS {
                continue;
            }
            if !(MIN_INTERVAL_MS..=MAX_INTERVAL_MS).contains(&entry.interval_ms) {
                continue;
            }
            let key = (base_tag(&entry.server).to_owned(), entry.kind);
            self.learned.insert(
                key,
                Memory {
                    interval: Some(entry.interval_ms),
                    probe_after: entry.probe_after.clamp(INIT_PROBE_AFTER, MAX_PROBE_AFTER),
                    updated_s: entry.updated_s,
                    ..Memory::default()
                },
            );
        }
    }

    fn export(&self, now_s: u64) -> Vec<StoredPush> {
        let mut entries: Vec<StoredPush> = self
            .learned
            .iter()
            .filter_map(|((server, kind), memory)| {
                let interval_ms = memory.interval?;
                if memory.updated_s > 0 && now_s.saturating_sub(memory.updated_s) > STALE_SECS {
                    return None;
                }
                Some(StoredPush {
                    server: server.clone(),
                    kind: *kind,
                    interval_ms,
                    probe_after: memory.probe_after.max(INIT_PROBE_AFTER),
                    updated_s: memory.updated_s,
                })
            })
            .collect();
        entries.sort_by_key(|entry| std::cmp::Reverse(entry.updated_s));
        entries.truncate(MAX_STORED);
        entries
    }
}

struct PushIo {
    rx: OwnedFd,
    tx: OwnedFd,
    alarm: OwnedFd,
}

pub struct Push {
    poll: Rc<Poll>,
    enabled: bool,
    io: Option<PushIo>,
    init_attempts: u8,
    init_retry: Option<Instant>,
    learner: Learner,
}

impl Push {
    pub fn new(poll: Rc<Poll>, enabled: bool) -> Self {
        let learner = Learner::default();
        let mut push = Self { poll, enabled, io: None, init_attempts: 0, init_retry: None, learner };
        push.try_init(Instant::now());
        push
    }

    fn try_init(&mut self, now: Instant) -> bool {
        if !self.enabled || self.io.is_some() {
            return false;
        }
        if !android::is_installed("com.google.android.gms") {
            info!("push heartbeat disabled: Google Play Services is not installed");
            self.enabled = false;
            self.init_retry = None;
            return false;
        }
        if android::has_push_receiver() {
            self.io = open_io(&self.poll);
            if self.io.is_some() {
                self.init_retry = None;
                info!("push heartbeat enabled");
                return true;
            }
            info!("push heartbeat disabled: kernel alarm or socket unavailable");
            self.enabled = false;
            self.init_retry = None;
            return false;
        }
        let delay = next_init_delay(self.init_attempts);
        let attempt = self.init_attempts;
        self.init_attempts = self.init_attempts.saturating_add(1);
        self.init_retry = Some(now + delay);
        if attempt == 0 {
            info!("push heartbeat receiver not ready; retrying in {}m", delay.as_secs() / 60);
        } else if usize::from(attempt) + 1 == INIT_RETRY_SECS.len() {
            info!("push heartbeat receiver still unavailable; retrying every hour");
        } else {
            debug!("push heartbeat receiver unavailable; retrying in {}m", delay.as_secs() / 60);
        }
        false
    }

    /// Next monotonic (non-waking) time to re-probe Google Play Services, if setup has not finished.
    pub fn init_due(&self) -> Option<Instant> {
        self.init_retry
    }

    /// Re-probes Google Play Services on schedule. Returns `true` when push support has just become active.
    pub fn retry_init(&mut self) -> bool {
        self.init_retry = None;
        self.try_init(Instant::now())
    }

    pub fn load(&mut self, stored: &[StoredPush]) {
        self.learner.load(stored, unix_secs());
    }

    pub fn export(&self) -> Vec<StoredPush> {
        self.learner.export(unix_secs())
    }

    pub fn take_dirty(&mut self) -> bool {
        mem::take(&mut self.learner.dirty)
    }

    pub fn next_channel(&mut self) -> Option<(OwnedFd, u64)> {
        let now = Instant::now();
        if self.init_retry.is_some_and(|at| at <= now) {
            self.try_init(now);
        }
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

    pub fn on_network_change(&mut self) {
        if self.learner.on_network_change() {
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
                    if push_disabled() {
                        disarm(&io.alarm);
                    } else {
                        apply(&io.alarm, action);
                    }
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
                    let action =
                        self.learner.on_end(generation, tag, kind, silent_ms, from_server, remaining, boot_ms());
                    if push_disabled() {
                        disarm(&io.alarm);
                    } else {
                        apply(&io.alarm, action);
                    }
                }
                _ => {}
            }
        }
    }

    pub fn hear_alarm(&mut self, active: bool, online: bool) {
        let Some(io) = &self.io else { return };
        let timeout = self.learner.wake_timeout_ms();
        android::hold_push_wake(timeout);
        let mut ticks = 0u64;
        unsafe { libc::read(io.alarm.as_raw_fd(), (&raw mut ticks).cast(), size_of::<u64>()) };
        if !active || push_disabled() {
            disarm(&io.alarm);
            self.reset_active();
            android::release_push_wake();
            return;
        }
        let now = boot_ms();
        let defer = self.learner.is_due(now) && (!online || android::is_battery_saver());
        let (action, _release) = self.learner.on_alarm_checked(now, defer);
        if defer {
            debug!("push heartbeat deferred (online={online})");
        }
        match action {
            AlarmAction::FireAndArm(at) => {
                debug!(
                    "push heartbeat alarm fired (wake {timeout}ms); next alarm in {}s",
                    at.saturating_sub(boot_ms()) / 1000
                );
                android::push_heartbeat(timeout);
                arm(&io.alarm, at);
            }
            AlarmAction::ReArm(at) => {
                arm(&io.alarm, at);
                if !self.learner.nudged {
                    android::release_push_wake();
                }
            }
            AlarmAction::Disarm => {
                disarm(&io.alarm);
                android::release_push_wake();
            }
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
    if let Err(e) = poll.add(&rx, PUSH_EVENTS).and_then(|()| poll.add_wake(&alarm, PUSH_ALARM)) {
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
        assert_eq!(learner.on_end(generation, "px-cf~1", mobile, 125_000, true, 0, 135_000), Action::Disarm);
        assert_eq!(learner.on_heard(generation, "px-cf~2", mobile, 140_000), (Action::Disarm, false));
        assert_eq!(learner.on_end(generation, "px-cf~2", mobile, 126_000, true, 0, 266_000), Action::Disarm);
        assert_eq!(learner.on_heard(generation, "px-cf~3", mobile, 270_000), (Action::Arm(376_250), false));
        assert_eq!(learner.on_heard(generation, "px-cf~3", wifi, 280_000), (Action::Disarm, false));
    }

    #[test]
    fn single_short_drop_does_not_ratchet_interval() {
        let mut learner = Learner::default();
        let (generation, _) = learner.next_generation();
        let mobile = Some(Kind::Mobile);
        learner.on_end(generation, "px-cf", mobile, 125_000, true, 0, 125_000);
        learner.on_end(generation, "px-cf", mobile, 125_000, true, 0, 250_000);
        // Single elevator drop at 36s must not lock interval to 25s.
        learner.on_end(generation, "px-cf", mobile, 36_000, true, 0, 300_000);
        assert_eq!(learner.on_heard(generation, "px-cf", mobile, 310_000), (Action::Arm(416_250), false));
        // A second consistent short close tightens it.
        learner.on_end(generation, "px-cf", mobile, 37_000, true, 0, 350_000);
        assert_eq!(learner.on_heard(generation, "px-cf", mobile, 360_000), (Action::Arm(385_000), false));
    }

    #[test]
    fn probes_upward_and_reverts_with_ceiling_on_relapse() {
        let mut learner = Learner::default();
        let (generation, _) = learner.next_generation();
        let mobile = Some(Kind::Mobile);
        learner.on_end(generation, "px-cf", mobile, 120_000, true, 0, 120_000);
        learner.on_end(generation, "px-cf", mobile, 120_000, true, 0, 240_000);
        let mut now = 300_000;
        for _ in 0..INIT_PROBE_AFTER {
            learner.on_heard(generation, "px-cf", mobile, now);
            now += 102_000;
            assert!(matches!(learner.on_alarm(now), AlarmAction::FireAndArm(_)));
            now += 200;
            learner.on_heard(generation, "px-cf", mobile, now);
        }
        let memory = &learner.learned[&("px-cf".to_owned(), mobile)];
        assert!(memory.interval.unwrap() > 102_000);
        let probed = memory.interval.unwrap();
        // Relapse reverts and doubles probe_after.
        learner.on_end(generation, "px-cf", mobile, 120_000, true, 0, now + 10_000);
        let memory = &learner.learned[&("px-cf".to_owned(), mobile)];
        assert_eq!(memory.interval, Some(102_000));
        assert_eq!(memory.ceiling, Some(probed));
        assert_eq!(memory.probe_after, INIT_PROBE_AFTER * 2);
    }

    #[test]
    fn ignores_stale_generation_and_client_closes() {
        let mut learner = Learner::default();
        let (gen1, _) = learner.next_generation();
        let (gen2, _) = learner.next_generation();
        let mobile = Some(Kind::Mobile);
        assert_eq!(learner.on_heard(gen1, "px-cf", mobile, 10_000), (Action::Disarm, false));
        assert_eq!(learner.on_end(gen2, "px-cf", mobile, 125_000, false, 0, 20_000), Action::Disarm);
        assert_eq!(learner.on_end(gen2, "px-cf", mobile, 125_000, false, 0, 30_000), Action::Disarm);
        assert_eq!(learner.on_heard(gen2, "px-cf", mobile, 40_000), (Action::Disarm, false));
    }

    #[test]
    fn alarm_rearms_when_traffic_arrived_and_fires_when_silent() {
        let mut learner = Learner::default();
        let (generation, _) = learner.next_generation();
        let mobile = Some(Kind::Mobile);
        learner.on_end(generation, "px-cf", mobile, 120_000, true, 0, 120_000);
        learner.on_end(generation, "px-cf", mobile, 120_000, true, 0, 240_000);
        assert_eq!(learner.on_heard(generation, "px-cf", mobile, 100_000), (Action::Arm(202_000), false));
        assert_eq!(learner.on_alarm(150_000), AlarmAction::ReArm(202_000));
        assert_eq!(learner.on_alarm(202_000), AlarmAction::FireAndArm(292_000));
        assert_eq!(learner.on_heard(generation, "px-cf", mobile, 204_200), (Action::Arm(306_200), true));
        assert_eq!(learner.wake_timeout_ms(), 5_500);
    }

    #[test]
    fn enters_cooldown_and_recovers_after_expiry_or_network_change() {
        let mut learner = Learner::default();
        let (generation, _) = learner.next_generation();
        let mobile = Some(Kind::Mobile);
        learner.on_end(generation, "px-cf", mobile, 120_000, true, 0, 120_000);
        learner.on_end(generation, "px-cf", mobile, 120_000, true, 0, 240_000);
        learner.on_heard(generation, "px-cf", mobile, 100_000);
        assert_eq!(learner.on_alarm(202_000), AlarmAction::FireAndArm(292_000));
        assert_eq!(learner.on_alarm(292_000), AlarmAction::FireAndArm(382_000));
        assert_eq!(learner.on_alarm(382_000), AlarmAction::FireAndArm(472_000));
        assert_eq!(learner.on_alarm(472_000), AlarmAction::Disarm);
        // Still cooling down before 15m.
        assert_eq!(learner.on_heard(generation, "px-cf", mobile, 600_000), (Action::Disarm, false));
        // Recovers after 15m cooldown.
        assert_eq!(
            learner.on_heard(generation, "px-cf", mobile, 508_000 + COOLDOWNS[0]),
            (Action::Arm(508_000 + COOLDOWNS[0] + 102_000), false)
        );
        // Network change also clears cooldown immediately.
        learner.enter_cooldown(2_000_000);
        assert_eq!(learner.on_heard(generation, "px-cf", mobile, 2_001_000), (Action::Disarm, false));
        learner.on_network_change();
        assert_eq!(learner.on_heard(generation, "px-cf", mobile, 2_002_000), (Action::Arm(2_104_000), false));
    }

    #[test]
    fn persists_and_filters_stale_entries() {
        let mut learner = Learner::default();
        let (generation, _) = learner.next_generation();
        let mobile = Some(Kind::Mobile);
        learner.on_end(generation, "px-cf", mobile, 125_000, true, 0, 125_000);
        learner.on_end(generation, "px-cf", mobile, 125_000, true, 0, 250_000);
        let now_s = unix_secs();
        let exported = learner.export(now_s);
        assert_eq!(exported.len(), 1);
        assert_eq!(exported[0].interval_ms, 106_250);

        let mut restored = Learner::default();
        restored.load(&exported, now_s + 60);
        let (gen2, _) = restored.next_generation();
        assert_eq!(restored.on_heard(gen2, "px-cf", mobile, 10_000), (Action::Arm(116_250), false));

        let mut stale = Learner::default();
        stale.load(&exported, now_s + STALE_SECS + 10);
        assert!(stale.learned.is_empty());
    }

    #[test]
    fn disables_after_three_unanswered_server_closes() {
        let mut learner = Learner::default();
        let (generation, _) = learner.next_generation();
        let mobile = Some(Kind::Mobile);
        learner.on_end(generation, "px-cf", mobile, 120_000, true, 0, 120_000);
        learner.on_end(generation, "px-cf", mobile, 120_000, true, 0, 240_000);
        for step in 0..3 {
            let base = step * 200_000 + 300_000;
            learner.on_heard(generation, "px-cf", mobile, base);
            assert!(matches!(learner.on_alarm(base + 102_000), AlarmAction::FireAndArm(_)));
            learner.on_end(generation, "px-cf", mobile, 120_000, true, 0, base + 120_000);
        }
        assert_eq!(learner.on_heard(generation, "px-cf", mobile, 900_000), (Action::Disarm, false));
    }

    #[test]
    fn defers_alarm_during_battery_saver_or_offline_without_cooldown() {
        let mut learner = Learner::default();
        let (generation, _) = learner.next_generation();
        let mobile = Some(Kind::Mobile);
        learner.on_end(generation, "px-cf", mobile, 120_000, true, 0, 120_000);
        learner.on_end(generation, "px-cf", mobile, 120_000, true, 0, 240_000);
        assert_eq!(learner.on_heard(generation, "px-cf", mobile, 100_000), (Action::Arm(202_000), false));
        learner.nudged = true;
        learner.nudged_at = Some(200_000);
        for step in 0..5 {
            let now = 202_000 + step * 102_000;
            let (action, release) = learner.on_alarm_checked(now, true);
            assert_eq!(action, AlarmAction::ReArm(now + 102_000));
            assert_eq!(release, step == 0);
            assert_eq!(learner.unanswered, 0);
            assert_eq!(learner.cooldown_until, 0);
        }
        assert_eq!(learner.on_alarm_checked(800_000, false), (AlarmAction::FireAndArm(890_000), false));
    }

    #[test]
    fn wake_lock_is_released_when_alarm_is_deferred_or_early() {
        let mut learner = Learner::default();
        let (generation, _) = learner.next_generation();
        let mobile = Some(Kind::Mobile);
        learner.on_end(generation, "px-cf", mobile, 120_000, true, 0, 120_000);
        learner.on_end(generation, "px-cf", mobile, 120_000, true, 0, 240_000);
        assert_eq!(learner.on_heard(generation, "px-cf", mobile, 100_000), (Action::Arm(202_000), false));
        assert_eq!(learner.on_alarm_checked(150_000, false), (AlarmAction::ReArm(202_000), false));
        assert!(!learner.nudged);
        let (action, _) = learner.on_alarm_checked(202_000, true);
        assert_eq!(action, AlarmAction::ReArm(304_000));
        assert!(!learner.nudged);
    }

    #[test]
    fn init_retry_backs_off_then_stays_hourly() {
        assert_eq!(next_init_delay(0), Duration::from_secs(60));
        assert_eq!(next_init_delay(1), Duration::from_secs(300));
        assert_eq!(next_init_delay(2), Duration::from_secs(900));
        assert_eq!(next_init_delay(3), Duration::from_secs(3_600));
        assert_eq!(next_init_delay(4), Duration::from_secs(3_600));
        assert_eq!(next_init_delay(u8::MAX), Duration::from_secs(3_600));
    }

    #[test]
    fn disabled_push_schedules_no_init_retry() {
        let poll = Rc::new(Poll::new().unwrap());
        let mut push = Push::new(poll, false);
        assert!(push.init_due().is_none());
        assert!(!push.retry_init());
        assert!(push.init_due().is_none());
    }
}
