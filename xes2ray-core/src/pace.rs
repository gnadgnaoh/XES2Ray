//! How fast QUIC sends. Usually that is as fast as the network takes it. With Brutal somebody has said how fast the
//! network is, and what gets lost is made up for.

use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use quinn_proto::congestion::{Controller, ControllerFactory};
use quinn_proto::{Connection, RttEstimator};

/// For how many seconds losses count, and the least number of bytes that says something about them.
const SECONDS: usize = 5;
const ENOUGH: u64 = 50 * 1200;
/// More than one of five packets is never made up for.
const LEAST: f64 = 0.8;
/// How much may be on its way as long as nobody knows how long an answer takes.
const UNKNOWN: u64 = 10_240;
/// Seconds: what was not sent in this time is not sent later, and how long it takes until there is more.
const BURST: f64 = 0.01;
const BREAK: f64 = 0.005;

/// Bytes in a second. What decides about them and what sends them share this.
struct Speed {
    /// So many are to arrive. If it is 0, the network decides.
    wanted: AtomicU64,
    /// So many have to be sent for that.
    needed: AtomicU64,
}

/// Makes what decides for a connection.
pub struct Factory {
    /// For as long as nobody has said how fast it is.
    pub usual: Arc<dyn ControllerFactory + Send + Sync>,
    pub wanted: u64,
    /// Whether losses are made up for.
    pub makes_up: bool,
}

impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, now: Instant, size: u16) -> Box<dyn Controller> {
        Box::new(Brutal {
            usual: self.usual.clone().build(now, size),
            speed: Arc::new(Speed { wanted: self.wanted.into(), needed: self.wanted.into() }),
            makes_up: self.makes_up,
            time: Duration::ZERO,
            min_rtt: Duration::ZERO,
            min_rtt_at: now,
            cap_bps: None,
            bloat_ticks: 0,
            clean_ticks: 0,
            last_check: now,
            size: size.into(),
            start: now,
            seconds: [(0, 0, 0); SECONDS],
        })
    }
}

struct Brutal {
    usual: Box<dyn Controller>,
    speed: Arc<Speed>,
    makes_up: bool,
    /// How long an answer takes, and how large a datagram may be.
    time: Duration,
    min_rtt: Duration,
    min_rtt_at: Instant,
    cap_bps: Option<u64>,
    bloat_ticks: u8,
    clean_ticks: u8,
    last_check: Instant,
    size: u64,
    start: Instant,
    /// The last seconds, and how many bytes have arrived and were lost in each of them. They begin with 1.
    seconds: [(u64, u64, u64); SECONDS],
}

impl Brutal {
    fn is_on(&self) -> bool {
        self.speed.wanted.load(Relaxed) > 0
    }

    fn count(&mut self, now: Instant, arrived: u64, lost: u64) {
        let second = now.saturating_duration_since(self.start).as_secs() + 1;
        let slot = &mut self.seconds[second as usize % SECONDS];
        if slot.0 != second {
            *slot = (second, 0, 0);
        }
        (slot.1, slot.2) = (slot.1 + arrived, slot.2 + lost);
    }

    fn decide(&mut self, now: Instant, is_idle: bool) {
        self.count(now, 0, 0);
        let second = now.saturating_duration_since(self.start).as_secs() + 1;
        let recent = self.seconds.iter().filter(|slot| slot.0 + SECONDS as u64 > second);
        let (arrived, lost) = recent.fold((0, 0), |(arrived, lost), slot| (arrived + slot.1, lost + slot.2));
        let all = arrived + lost;
        let wanted = self.speed.wanted.load(Relaxed);
        if !is_idle
            && all >= ENOUGH
            && !self.min_rtt.is_zero()
            && now.saturating_duration_since(self.last_check) >= Duration::from_millis(500)
        {
            self.last_check = now;
            let window_secs = now.saturating_duration_since(self.start).as_secs().clamp(1, SECONDS as u64);
            let goodput = arrived / window_secs;
            let inflated = self.time > self.min_rtt.mul_f64(2.0).max(self.min_rtt + Duration::from_millis(80));
            let clean = self.time <= self.min_rtt.mul_f64(1.3).max(self.min_rtt + Duration::from_millis(30));
            let base_wanted = self.cap_bps.unwrap_or(wanted).min(wanted);
            if inflated && goodput < base_wanted * 3 / 4 {
                self.bloat_ticks = self.bloat_ticks.saturating_add(1);
                self.clean_ticks = 0;
                if self.bloat_ticks >= 2 {
                    self.cap_bps = Some((goodput * 115 / 100).clamp(65_536, wanted.max(65_536)));
                }
            } else if clean {
                self.bloat_ticks = 0;
                self.clean_ticks = self.clean_ticks.saturating_add(1);
                if self.clean_ticks >= 2
                    && let Some(cap) = self.cap_bps
                {
                    let next = cap.saturating_mul(120) / 100;
                    self.cap_bps = (next < wanted).then_some(next);
                    self.clean_ticks = 0;
                }
            }
        }
        if let Some(cap) = self.cap_bps {
            self.speed.needed.store(cap.min(wanted), Relaxed);
        } else {
            let share = if self.makes_up && all >= ENOUGH { (arrived as f64 / all as f64).max(LEAST) } else { 1.0 };
            self.speed.needed.store((wanted as f64 / share) as u64, Relaxed);
        }
    }
}

impl Controller for Brutal {
    fn on_sent(&mut self, now: Instant, bytes: u64, last: u64) {
        if !self.is_on() {
            self.usual.on_sent(now, bytes, last);
        }
    }

    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, is_idle: bool, time: &RttEstimator) {
        let rtt = time.get();
        self.time = rtt;
        if !is_idle && !rtt.is_zero() {
            let expired = now.saturating_duration_since(self.min_rtt_at) > Duration::from_secs(180);
            let clean = self.min_rtt.is_zero()
                || rtt <= self.min_rtt.mul_f64(1.3).max(self.min_rtt + Duration::from_millis(30));
            if self.min_rtt.is_zero() || rtt < self.min_rtt || (expired && clean) {
                self.min_rtt = rtt;
                self.min_rtt_at = now;
            }
        }
        if self.is_on() {
            self.count(now, bytes, 0);
        } else {
            self.usual.on_ack(now, sent, bytes, is_idle, time);
        }
    }

    fn on_end_acks(&mut self, now: Instant, flying: u64, is_idle: bool, last: Option<u64>) {
        if self.is_on() {
            self.decide(now, is_idle);
        } else {
            self.usual.on_end_acks(now, flying, is_idle, last);
        }
    }

    fn on_congestion_event(&mut self, now: Instant, sent: Instant, is_long: bool, lost: u64) {
        if self.is_on() {
            self.count(now, 0, lost);
        } else {
            self.usual.on_congestion_event(now, sent, is_long, lost);
        }
    }

    fn on_mtu_update(&mut self, size: u16) {
        self.size = size.into();
        self.usual.on_mtu_update(size);
    }

    fn window(&self) -> u64 {
        if !self.is_on() {
            return self.usual.window();
        }
        if self.time.is_zero() {
            return UNKNOWN;
        }
        let speed = self.speed.needed.load(Relaxed) as f64;
        ((2.0 * speed * self.time.as_secs_f64()) as u64).max(4 * self.size)
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            usual: self.usual.clone_box(),
            speed: self.speed.clone(),
            makes_up: self.makes_up,
            time: self.time,
            min_rtt: self.min_rtt,
            min_rtt_at: self.min_rtt_at,
            cap_bps: self.cap_bps,
            bloat_ticks: self.bloat_ticks,
            clean_ticks: self.clean_ticks,
            last_check: self.last_check,
            size: self.size,
            start: self.start,
            seconds: self.seconds,
        })
    }

    fn initial_window(&self) -> u64 {
        self.usual.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Spreads over the time what a connection sends with Brutal. The library would only see to it that not too much is
/// on its way.
pub struct Pace {
    speed: Arc<Speed>,
    /// How many bytes may go out at `at`. It is less than nothing if there were too many.
    budget: f64,
    at: Instant,
    /// When there may be more, if there was too much.
    pub until: Option<Instant>,
}

impl Pace {
    /// None if the network always decides for this connection.
    pub fn of(connection: &Connection, now: Instant) -> Option<Self> {
        let brutal = connection.congestion_state().clone_box().into_any().downcast::<Brutal>().ok()?;
        Some(Self { speed: brutal.speed.clone(), budget: 0.0, at: now, until: None })
    }

    /// From now on so many bytes are to arrive in a second.
    pub fn set(&self, speed: u64) {
        self.speed.needed.store(speed, Relaxed);
        self.speed.wanted.store(speed, Relaxed);
    }

    /// How many datagrams of this size may go out now. If it is none, `until` is when to ask again.
    pub fn count(&mut self, now: Instant, size: usize) -> usize {
        self.until = None;
        let speed = self.speed.needed.load(Relaxed) as f64;
        if speed == 0.0 {
            return usize::MAX;
        }
        let size = size as f64;
        let passed = now.saturating_duration_since(self.at).as_secs_f64();
        self.budget = (self.budget + speed * passed).min((speed * BURST).max(10.0 * size));
        self.at = now;
        if self.budget < size {
            // To wake up for each of them would cost too much.
            let goal = (speed * BREAK).max(size);
            self.until = Some(now + Duration::from_secs_f64((goal - self.budget) / speed));
            return 0;
        }
        let count = (self.budget / size) as usize;
        if speed < 150_000.0 { count.min(1) } else { count }
    }

    pub fn sent(&mut self, size: usize) {
        self.budget -= size as f64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn_proto::congestion::BbrConfig;

    fn brutal(wanted: u64, makes_up: bool, now: Instant) -> Box<Brutal> {
        let made = Arc::new(Factory { usual: Arc::new(BbrConfig::default()), wanted, makes_up }).build(now, 1200);
        made.into_any().downcast().unwrap()
    }

    #[test]
    fn what_gets_lost_is_made_up_for() {
        let now = Instant::now();
        let after = |seconds: f64| now + Duration::from_secs_f64(seconds);
        let mut one = brutal(1_000_000, true, now);
        let needed = |one: &Brutal| one.speed.needed.load(Relaxed);
        assert_eq!((needed(&one), one.window()), (1_000_000, UNKNOWN));
        // This is not enough to say anything.
        one.count(now, 20_000, 20_000);
        one.decide(now, false);
        assert_eq!(needed(&one), 1_000_000);
        one.count(after(0.5), 160_000, 0);
        one.decide(after(0.5), false);
        assert_eq!(needed(&one), 1_111_111);
        one.count(after(0.6), 0, 700_000);
        one.decide(after(0.6), false);
        assert_eq!(needed(&one), 1_250_000);
        // After a while it does not matter any more.
        one.count(after(5.5), 90_000, 10_000);
        one.decide(after(5.5), false);
        assert_eq!(needed(&one), 1_111_111);
        one.time = Duration::from_millis(100);
        assert_eq!(one.window(), 222_222);
        let mut other = brutal(1_000_000, false, now);
        other.count(now, 100_000, 100_000);
        other.decide(now, false);
        assert_eq!(needed(&other), 1_000_000);
    }

    #[test]
    fn datagrams_go_out_as_fast_as_wanted() {
        for speed in [65_536, 1_000_000, 50_000_000] {
            let start = Instant::now();
            let brutal = brutal(speed, false, start);
            let mut pace = Pace { speed: brutal.speed.clone(), budget: 0.0, at: start, until: None };
            let (mut now, mut sent, mut breaks) = (start, 0, 0);
            while now < start + Duration::from_secs(2) {
                let count = pace.count(now, 1200).min(32);
                if count == 0 {
                    // Nobody wakes up at exactly the right time.
                    now = pace.until.unwrap() + Duration::from_millis(1);
                    breaks += 1;
                    continue;
                }
                pace.sent(count * 1200);
                sent += count as u64 * 1200;
            }
            assert!(sent.abs_diff(2 * speed) < speed / 50 + 12_000, "{speed}: {sent}");
            assert!(breaks <= 1000, "{speed}: {breaks}");
        }
    }

    #[test]
    fn without_a_speed_the_network_decides() {
        let now = Instant::now();
        let brutal = brutal(0, true, now);
        assert_eq!(brutal.window(), brutal.usual.window());
        let mut pace = Pace { speed: brutal.speed.clone(), budget: 0.0, at: now, until: None };
        assert_eq!((pace.count(now, 1200), pace.until), (usize::MAX, None));
        pace.set(500_000);
        assert_eq!((pace.count(now, 1200), brutal.window()), (0, UNKNOWN));
        assert!(pace.until.unwrap() - now < Duration::from_millis(6));
    }

    #[test]
    fn bufferbloat_caps_brutal_rate_and_recovers() {
        let start = Instant::now();
        let after = |ms: u64| start + Duration::from_millis(ms);
        let mut one = brutal(1_000_000, true, start);
        let needed = |one: &Brutal| one.speed.needed.load(Relaxed);
        one.min_rtt = Duration::from_millis(30);
        one.min_rtt_at = start;
        one.time = Duration::from_millis(150);
        one.count(after(1_000), 400_000, 100_000);
        one.decide(after(1_000), false);
        assert_eq!(one.cap_bps, None);
        one.decide(after(1_600), false);
        let capped = needed(&one);
        assert!((65_536..600_000).contains(&capped), "unexpected cap: {capped}");

        // Once RTT settles back near min_rtt, cap steps up by 20% every 2 clean ticks.
        one.time = Duration::from_millis(35);
        one.decide(after(2_200), false);
        one.decide(after(2_800), false);
        assert!(needed(&one) > capped);
    }

    #[test]
    fn pure_loss_without_rtt_inflation_keeps_brutal_compensation() {
        let start = Instant::now();
        let after = |ms: u64| start + Duration::from_millis(ms);
        let mut one = brutal(1_000_000, true, start);
        one.min_rtt = Duration::from_millis(30);
        one.min_rtt_at = start;
        one.time = Duration::from_millis(35);
        one.count(after(1_000), 400_000, 100_000);
        one.decide(after(1_000), false);
        one.decide(after(1_600), false);
        assert_eq!(one.cap_bps, None);
        assert_eq!(one.speed.needed.load(Relaxed), 1_250_000);
    }

    #[test]
    fn app_limited_traffic_does_not_cap_brutal_rate() {
        let start = Instant::now();
        let after = |ms: u64| start + Duration::from_millis(ms);
        let mut one = brutal(1_000_000, true, start);
        one.min_rtt = Duration::from_millis(30);
        one.min_rtt_at = start;
        one.time = Duration::from_millis(200);
        one.count(after(1_000), 100_000, 0);
        one.decide(after(1_000), true);
        one.decide(after(1_600), true);
        assert_eq!(one.cap_bps, None);
    }
}
