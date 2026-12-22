//! Decides what runs and which rules apply, from what the app asked for and what happens on the phone.

use std::io;
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bridge::{self, Bridge, Task};
use crate::firewall::{Entrance, Policy};
use crate::kernel::{self, Kernel};
use crate::log::Log;
use crate::network::{Kind, Network};
use crate::probe::{self, Verdict};
use crate::process::{Process, Program};
use crate::route::Family;
use crate::state::{self, State};
use crate::sys::Poll;
use crate::xray::{Traffic, Xray};
use crate::{android, tether};

/// Numbers of the outputs of Xray and bpf2socks in [`Poll`].
pub const XRAY: u64 = 1;
pub const BRIDGE: u64 = 5;

/// Many things change when the phone moves to another network. They are looked at once nothing has
/// happened for this long.
const CALM: Duration = Duration::from_millis(80);

/// Or once this much time has passed.
const RESTLESS: Duration = Duration::from_millis(500);

/// After it has worked for this long, earlier failures no longer count.
const STABLE: Duration = Duration::from_secs(60);

/// Connections through something that has been replaced get this long to finish.
const GRACE: Duration = Duration::from_secs(5);

/// After this many failures in a row apps are no longer kept waiting for the next attempt.
const PATIENCE: u32 = 3;

const FIRST_BREAK: Duration = Duration::from_secs(5);
const LONGEST_BREAK: Duration = Duration::from_secs(600);

/// How connections get from the apps to Xray.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// The firewall hands them over as they are.
    #[default]
    Tproxy,
    /// BPF programs give them another destination.
    Bpf2socks,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Networks {
    #[default]
    All,
    Wifi,
    Mobile,
}

impl Networks {
    /// Without a connection the answer is yes, so that nothing slips through once there is one.
    fn include(self, kind: Option<Kind>) -> bool {
        match (self, kind) {
            (Self::All, _) | (_, None) => true,
            (Self::Wifi, Some(kind)) => kind != Kind::Mobile,
            (Self::Mobile, Some(kind)) => kind == Kind::Mobile,
        }
    }
}

/// What the app asks for.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    /// The app recognises its plan by this.
    #[serde(default)]
    id: String,
    /// Name of the server.
    name: String,
    /// Xray's config, complete but for what only the daemon knows.
    config: Value,
    #[serde(default)]
    mode: Mode,
    #[serde(default)]
    networks: Networks,
    /// Package names, and whether they are the only apps that use the proxy or the only ones that do not.
    #[serde(default)]
    apps: Vec<String>,
    #[serde(default)]
    only_apps: bool,
    #[serde(default)]
    hotspot: bool,
    ipv6: bool,
    quic: bool,
    /// TCP ports that never use the proxy.
    #[serde(default)]
    direct_ports: Vec<String>,
    /// Without the proxy there is no internet.
    #[serde(default)]
    strict: bool,
    /// Whether to go on after a restart of the phone.
    #[serde(default)]
    pub autostart: bool,
}

/// What the app shows.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status<'a> {
    state: &'static str,
    /// The plan that is followed.
    plan: Option<&'a str>,
    name: Option<&'a str>,
    /// When the proxy was switched on, on the clock that counts from the start of the phone.
    since: Option<u64>,
    interface: Option<&'a str>,
    kind: Option<Kind>,
    tethered: &'a [String],
    /// Why there is no proxy right now.
    problem: Option<&'a str>,
    without_ipv6: Option<&'a str>,
}

/// What has been replaced, but still has connections.
enum Old {
    Process(Xray),
    /// A server, by the names that the current process has for it.
    Server(Vec<String>),
}

pub struct Engine {
    poll: Rc<Poll>,
    xray_program: Program,
    bridge_program: Program,
    kernel: Kernel,
    pub log: Log,
    state: State,
    since: Option<u64>,
    network: Network,
    /// User IDs of the apps in the plan.
    users: Vec<(u32, u32)>,
    xray: Option<Xray>,
    /// What was there before, and until when it may finish what it has begun.
    old: Option<(Old, Instant)>,
    bridge: Option<Bridge>,
    /// Which of two directories the next Xray gets. While it takes over there are two of them.
    turn: bool,
    failures: u32,
    /// Since when everything works.
    fine: Option<Instant>,
    problem: Option<String>,
    retry: Option<Instant>,
    /// When to look at the network, and when to do so at the latest.
    look: Option<(Instant, Instant)>,
    /// The mode in which connections have proven to arrive at Xray.
    tested: Option<Mode>,
    /// What went through processes that have ended.
    traffic: Traffic,
}

impl Engine {
    /// `programs` is the directory with Xray and bpf2socks.
    pub fn new(poll: Rc<Poll>, programs: &Path) -> Result<Self> {
        Ok(Self {
            poll,
            xray_program: Program::open(programs, "xray")?,
            bridge_program: Program::open(programs, "bpf2socks")?,
            kernel: Kernel::open()?,
            log: Log::default(),
            state: State::load(),
            since: None,
            network: Network::default(),
            users: Vec::new(),
            xray: None,
            old: None,
            bridge: None,
            turn: false,
            failures: 0,
            fine: None,
            problem: None,
            retry: None,
            look: None,
            tested: None,
            traffic: Traffic::default(),
        })
    }

    /// Goes on where an earlier daemon stopped.
    pub fn resume(&mut self) {
        if self.state.resumes() {
            let plan = self.state.plan.clone().unwrap();
            if let Err(e) = self.enter(plan) {
                self.failures = PATIENCE;
                self.fail(format!("{e:#}"));
            }
        } else if self.state.on || self.kernel.is_dirty() {
            self.stop();
        }
    }

    pub fn is_on(&self) -> bool {
        self.state.on
    }

    /// Switches the proxy on or changes how it works. If that fails, it goes on with the last plan.
    pub fn start(&mut self, plan: Plan) -> Result<()> {
        let old = self.state.plan.clone().filter(|_| self.state.on);
        self.enter(plan).inspect_err(|_| {
            if old.is_none_or(|old| self.enter(old).is_err()) {
                self.stop();
            }
        })
    }

    fn enter(&mut self, plan: Plan) -> Result<()> {
        if self.xray.is_none() {
            self.network = self.kernel.network()?;
        }
        self.use_config(&plan.config)?;
        self.failures = 0;
        self.retry = None;
        self.problem = None;
        self.since.get_or_insert_with(uptime);
        self.users = users(&plan);
        let hotspot = plan.hotspot;
        self.state.plan = Some(plan);
        self.state.on = true;
        kernel::tune(&mut self.state.settings);
        self.set_hardware_offload(!hotspot);
        self.save();

        self.lead()?;
        if let Some((_, until)) = &mut self.old {
            // Only from now on it gets no new ones.
            *until = Instant::now() + GRACE;
        }
        self.fine = Some(Instant::now());
        Ok(())
    }

    pub fn stop(&mut self) {
        self.state.on = false;
        self.clear();
        self.save();
    }

    /// Makes room for another daemon, or for the phone to switch off.
    pub fn leave(&mut self) {
        if self.state.on && self.state.plan.as_ref().is_some_and(|plan| plan.strict) {
            self.end_xray();
            let _ = self.follow();
        } else {
            self.clear();
        }
        self.save();
    }

    fn clear(&mut self) {
        // Without Xray the rules would leave apps without a network.
        for _ in 0..3 {
            match self.kernel.follow(None) {
                Ok(()) => break,
                Err(e) => self.log.say("Error", format!("cannot remove the rules: {e:#}")),
            }
        }
        self.end_bridge();
        kernel::restore(&mut self.state.settings);
        self.set_hardware_offload(true);
        self.end_xray();
        self.since = None;
        self.retry = None;
        self.problem = None;
    }

    fn save(&mut self) {
        if let Err(e) = self.state.save() {
            self.log.say("Warning", format!("{e:#}"));
        }
    }

    /// Makes Xray work with `config`.
    fn use_config(&mut self, config: &Value) -> Result<()> {
        if self.xray.as_ref().is_some_and(|xray| xray.is(config)) {
            return Ok(());
        }
        self.end_old();
        if let Some(xray) = self.xray.as_mut().filter(|xray| xray.can_become(config)) {
            match xray.change_server(&self.xray_program, config) {
                Ok(old) => {
                    self.old = Some((Old::Server(old), Instant::now() + GRACE));
                    return Ok(());
                }
                Err(e) => self.log.say("Warning", format!("cannot change the server in place: {e:#}")),
            }
        }
        let new = self.launch(config)?;
        if let Some(old) = self.xray.replace(new) {
            self.poll.remove(&old.process)?;
            self.old = Some((Old::Process(old), Instant::now() + GRACE));
        }
        Ok(())
    }

    fn launch(&mut self, config: &Value) -> Result<Xray> {
        self.end_old();
        let directory = state::path(if self.turn { "run-1" } else { "run-0" });
        // bpf2socks only knows one port.
        let port = self.bridge.as_ref().map(|bridge| bridge.task.socks);
        let log = &mut |printed: &[u8]| self.log.add(printed);
        let xray = Xray::start(&self.xray_program, config, directory, port, log)?;
        self.poll.add(&xray.process, XRAY)?;
        self.turn = !self.turn;
        Ok(xray)
    }

    fn end_xray(&mut self) {
        if let Some(xray) = self.xray.take() {
            self.end(xray);
        }
        self.end_old();
    }

    fn end_old(&mut self) {
        match self.old.take() {
            Some((Old::Process(xray), _)) => self.end(xray),
            Some((Old::Server(old), _)) => {
                if let Some(xray) = &self.xray
                    && let Err(e) = xray.forget(&self.xray_program, &old)
                {
                    self.log.say("Warning", format!("the old server may still be in use: {e:#}"));
                }
            }
            None => {}
        }
    }

    fn end(&mut self, xray: Xray) {
        if let Ok(traffic) = xray.traffic() {
            self.traffic += traffic;
        }
    }

    fn end_bridge(&mut self) {
        self.bridge = None;
        if let Err(e) = bridge::clean_up(&self.bridge_program) {
            self.log.say("Error", format!("cannot remove what bpf2socks has left: {e:#}"));
        }
    }

    /// Xray has printed something, or it is gone.
    pub fn hear_xray(&mut self) {
        let Some(xray) = &mut self.xray else { return };
        if let Some(end) = hear(&mut xray.process, &mut self.log) {
            self.xray = None;
            self.fail(end);
        }
    }

    /// The same for bpf2socks.
    pub fn hear_bridge(&mut self) {
        let Some(bridge) = &mut self.bridge else { return };
        if let Some(end) = hear(&mut bridge.process, &mut self.log) {
            self.bridge = None;
            self.fail(end);
        }
    }

    fn fail(&mut self, reason: String) {
        self.log.say("Error", &reason);
        if self.fine.take().is_some_and(|since| since.elapsed() > STABLE) {
            self.failures = 0;
        }
        self.failures += 1;
        self.problem = Some(reason);
        if self.failures < PATIENCE {
            return self.revive();
        }
        let longer = 2u32.saturating_pow(self.failures - PATIENCE);
        self.retry = Some(Instant::now() + FIRST_BREAK.saturating_mul(longer).min(LONGEST_BREAK));
        if self.failures == PATIENCE {
            android::tell_app(self.problem.as_deref().unwrap_or_default());
        }
        // From now on apps go on without the proxy, or without a network if that is what the user wants.
        if let Err(e) = self.follow() {
            self.log.say("Error", format!("{e:#}"));
        }
    }

    fn revive(&mut self) {
        self.retry = None;
        match self.restart() {
            Ok(()) => {
                self.problem = None;
                self.fine = Some(Instant::now());
            }
            Err(e) => self.fail(format!("{e:#}")),
        }
    }

    /// Starts what is missing.
    fn restart(&mut self) -> Result<()> {
        let Some(plan) = &self.state.plan else { return Ok(()) };
        if self.xray.is_none() {
            let config = plan.config.clone();
            self.xray = Some(self.launch(&config)?);
        }
        self.lead()
    }

    /// Leads connections to Xray, and makes sure that they arrive.
    fn lead(&mut self) -> Result<()> {
        self.follow()?;
        self.test()
    }

    /// The plan, if it applies on this network.
    fn active_plan(&self) -> Option<&Plan> {
        self.state.plan.as_ref().filter(|plan| self.state.on && plan.networks.include(self.network.kind))
    }

    /// What bpf2socks has to do, if it is needed.
    fn task(&self) -> Option<Task> {
        let plan = self.active_plan().filter(|plan| plan.mode == Mode::Bpf2socks && self.retry.is_none())?;
        let xray = self.xray.as_ref()?;
        Some(Task {
            socks: xray.port,
            users: self.users.clone(),
            only_users: plan.only_apps,
            hotspot: plan.hotspot,
            ipv6: plan.ipv6 && xray.ipv6 && self.kernel.without_ipv6.is_none(),
        })
    }

    /// The rules that fit the situation.
    fn policy(&self) -> Option<Policy> {
        let plan = self.active_plan()?;
        let entrance = match (plan.mode, &self.xray, &self.bridge) {
            // It takes a break after too many failures.
            _ if self.retry.is_some() => Entrance::Closed,
            (Mode::Tproxy, Some(xray), _) => {
                Entrance::Tproxy { port: xray.port, ipv6: xray.ipv6 && self.kernel.without_ipv6.is_none() }
            }
            (Mode::Bpf2socks, Some(_), Some(bridge)) => Entrance::Bridge { port: bridge.port },
            _ => Entrance::Closed,
        };
        (entrance != Entrance::Closed || plan.strict).then(|| Policy {
            entrance,
            users: self.users.clone(),
            only_users: plan.only_apps,
            hotspot: plan.hotspot,
            ipv6: plan.ipv6,
            quic: plan.quic,
            direct_ports: plan.direct_ports.clone(),
        })
    }

    /// Makes bpf2socks and the rules fit the situation.
    fn follow(&mut self) -> Result<()> {
        let task = self.task();
        let needed = task.is_some();
        if let Some(task) = task.filter(|task| self.bridge.as_ref().is_none_or(|bridge| bridge.task != *task)) {
            // There can only be one, and what slips through in between is refused.
            self.bridge = None;
            let bridge = Bridge::start(&self.bridge_program, task, &mut |printed| self.log.add(printed))?;
            self.poll.add(&bridge, BRIDGE)?;
            self.bridge = Some(bridge);
        }
        if let Some(bridge) = &mut self.bridge {
            bridge.follow(&self.network)?;
        }
        let policy = self.policy();
        self.kernel.follow(policy.as_ref().map(|policy| (policy, &self.network)))?;
        if !needed {
            self.end_bridge();
        }
        Ok(())
    }

    /// Finds out whether connections really arrive at Xray. Once is enough, but it takes a network.
    fn test(&mut self) -> Result<()> {
        let mode = self.active_plan().map(|plan| plan.mode);
        let Some(policy) = self.policy().filter(|_| self.tested != mode) else { return Ok(()) };
        // User 9999 is nobody on Android.
        let user = if policy.only_users { policy.users.first().map(|users| users.0) } else { Some(9999) };
        let Some(user) = user.filter(|_| policy.entrance != Entrance::Closed) else { return Ok(()) };
        let mut works = true;
        for (name, test) in [("TCP", probe::tcp as fn(Family, u32) -> Verdict), ("UDP", probe::udp)] {
            match test(Family::V4, user) {
                Verdict::Works => {}
                Verdict::Broken(why) => bail!("the kernel does not hand over {name} connections: {why}"),
                Verdict::Unknown => works = false,
            }
            if policy.ipv6
                && self.kernel.without_ipv6.is_none()
                && let Verdict::Broken(why) = test(Family::V6, user)
            {
                self.kernel.without_ipv6 = Some(format!("{name}: {why}"));
            }
        }
        if works {
            self.tested = mode;
        }
        self.follow()
    }

    /// Something about networks has changed.
    pub fn hear_network(&mut self) {
        let now = Instant::now();
        let latest = self.look.map_or(now + RESTLESS, |(_, latest)| latest);
        self.look = Some((latest.min(now + CALM), latest));
    }

    fn look_around(&mut self) -> Result<()> {
        self.look = None;
        if !self.state.on {
            return Ok(());
        }
        let network = self.kernel.network()?;
        // Without a connection everything stays as it is until there is one again.
        if network.interface.is_none() && self.network.interface.is_some() {
            return Ok(());
        }
        if self.kernel.stale {
            // Someone has removed the rules, and may have done the same to the programs of bpf2socks.
            self.bridge = None;
        }
        let old = std::mem::replace(&mut self.network, network);
        if old.interface != self.network.interface {
            self.log.say("Info", format!("the network is now {}", self.network.interface.as_deref().unwrap_or("none")));
        }
        // Connections to the server would stay on the old network until it is gone for good. IPv4 and
        // IPv6 do not always move at the same time, so the interface does not tell.
        let mut left = old.addresses;
        left.retain(|address| !self.network.addresses.contains(address));
        if !left.is_empty()
            && let Some(xray) = &self.xray
            && let Err(e) = xray.close_connections(&left)
        {
            // Not every kernel can do that, but a new process does not have any.
            self.log.say("Info", format!("Xray starts again, as its old connections cannot be closed: {e}"));
            self.end_xray();
            return self.restart();
        }
        self.lead()
    }

    /// Apps were installed or removed. Returns whether ours is still there.
    pub fn hear_packages(&mut self) -> bool {
        if !android::is_installed(android::APP) {
            return false;
        }
        if let Some(plan) = self.state.plan.as_ref().filter(|_| self.state.on) {
            self.users = users(plan);
            if let Err(e) = self.follow() {
                self.fail(format!("{e:#}"));
            }
        }
        true
    }

    /// When there is something to do again.
    pub fn deadline(&self) -> Option<Instant> {
        let grace = self.old.as_ref().map(|(_, until)| *until);
        self.look.map(|(at, _)| at).into_iter().chain(self.retry).chain(grace).min()
    }

    /// Does what is due.
    pub fn work(&mut self) {
        let due = |at: Option<Instant>| at.is_some_and(|at| at <= Instant::now());
        if due(self.look.map(|(at, _)| at))
            && let Err(e) = self.look_around()
        {
            self.fail(format!("{e:#}"));
        }
        if due(self.retry) {
            self.revive();
        }
        if due(self.old.as_ref().map(|(_, until)| *until)) {
            self.end_old();
        }
    }

    pub fn status(&self) -> Status<'_> {
        let plan = self.state.plan.as_ref().filter(|_| self.state.on);
        Status {
            state: match plan {
                None => "off",
                Some(plan) if !plan.networks.include(self.network.kind) => "paused",
                Some(_) if self.xray.is_none() || self.problem.is_some() => "down",
                Some(_) => "on",
            },
            plan: plan.map(|plan| plan.id.as_str()),
            name: plan.map(|plan| plan.name.as_str()),
            since: self.since,
            interface: self.network.interface.as_deref(),
            kind: self.network.kind,
            tethered: &self.network.tethered,
            problem: self.problem.as_deref(),
            without_ipv6: self.kernel.without_ipv6.as_deref(),
        }
    }

    /// What went through the proxy and past it since the daemon started.
    pub fn traffic(&self) -> Result<Traffic> {
        let xray = self.xray.as_ref().context("Xray does not run")?;
        let mut sum = self.traffic;
        sum += xray.traffic()?;
        if let Some((Old::Process(old), _)) = &self.old {
            sum += old.traffic()?;
        }
        Ok(sum)
    }

    /// Android's shortcut through the modem's hardware. It would lead hotspot clients past the proxy.
    fn set_hardware_offload(&mut self, allowed: bool) {
        let wanted = match (allowed, &self.state.hardware_offload) {
            (false, None) => "1".to_owned(),
            (true, Some(before)) => before.clone(),
            _ => return,
        };
        match tether::set_hardware_offload(&wanted) {
            Ok(before) => self.state.hardware_offload = (!allowed).then_some(before),
            Err(e) => self.log.say("Warning", format!("cannot change the hotspot's hardware shortcut: {e:#}")),
        }
    }

    /// Our app is gone, so nothing of it may stay.
    pub fn vanish(&mut self) -> io::Result<()> {
        self.stop();
        std::fs::remove_dir_all(state::DIRECTORY)
    }
}

/// Takes what a process has printed. Returns how it ended if it did.
fn hear(process: &mut Process, log: &mut Log) -> Option<String> {
    let mut printed = Vec::new();
    let alive = process.read_output(&mut printed);
    log.add(&printed);
    (!alive).then(|| process.stop())
}

fn users(plan: &Plan) -> Vec<(u32, u32)> {
    let mut apps = plan.apps.clone();
    if !plan.only_apps {
        // Our app tests servers itself, and that has to work without the proxy.
        apps.push(android::APP.to_owned());
    }
    android::users_of(&apps)
}

/// Milliseconds since the phone was switched on, like Android's `SystemClock.elapsedRealtime()`.
fn uptime() -> u64 {
    let mut time: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut time) };
    time.tv_sec as u64 * 1000 + time.tv_nsec as u64 / 1_000_000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_modes_include_what_their_name_says() {
        assert!(Networks::All.include(Some(Kind::Vpn)));
        assert!(Networks::Wifi.include(Some(Kind::Wired)) && !Networks::Wifi.include(Some(Kind::Mobile)));
        assert!(Networks::Mobile.include(Some(Kind::Mobile)) && !Networks::Mobile.include(Some(Kind::Wifi)));
        assert!(Networks::Mobile.include(None));
    }
}
