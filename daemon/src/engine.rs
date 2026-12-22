//! Decides what runs and which rules apply, from what the app asked for and what happens on the phone.

use std::io;
use std::rc::Rc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::firewall::Policy;
use crate::kernel::{self, Kernel};
use crate::log::Log;
use crate::network::{Kind, Network};
use crate::probe::{self, Verdict};
use crate::route::Family;
use crate::state::{self, State};
use crate::sys::Poll;
use crate::xray::{Program, Traffic, USER, Xray};
use crate::{android, diag, tether};

/// Number of Xray's output in [`Poll`].
pub const XRAY: u64 = 1;

/// Several things change when the phone moves to another network. This long after the first one they
/// are looked at together.
const CALM: Duration = Duration::from_millis(80);

/// An Xray that has lived this long was fine, and earlier failures no longer count.
const STABLE: Duration = Duration::from_secs(60);

/// After this many failures in a row apps are no longer kept waiting for the next attempt.
const PATIENCE: u32 = 3;

const FIRST_BREAK: Duration = Duration::from_secs(5);
const LONGEST_BREAK: Duration = Duration::from_secs(600);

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
    /// Name of the server.
    name: String,
    /// Xray's config, complete but for what only the daemon knows.
    config: Value,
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

pub struct Engine {
    poll: Rc<Poll>,
    program: Program,
    kernel: Kernel,
    pub log: Log,
    state: State,
    since: Option<u64>,
    network: Network,
    /// User IDs of the apps in the plan.
    users: Vec<(u32, u32)>,
    xray: Option<Xray>,
    /// Which of two directories the next Xray gets. While it takes over there are two of them.
    turn: bool,
    failures: u32,
    problem: Option<String>,
    retry: Option<Instant>,
    look: Option<Instant>,
    /// Whether the kernel has proven that it hands over connections.
    tested: bool,
    /// What went through processes that have ended.
    traffic: Traffic,
}

impl Engine {
    pub fn new(poll: Rc<Poll>, program: Program) -> Result<Self> {
        Ok(Self {
            poll,
            program,
            kernel: Kernel::open()?,
            log: Log::default(),
            state: State::load(),
            since: None,
            network: Network::default(),
            users: Vec::new(),
            xray: None,
            turn: false,
            failures: 0,
            problem: None,
            retry: None,
            look: None,
            tested: false,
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

    /// Switches the proxy on or changes how it works. If Xray does not accept the plan, everything
    /// stays as it was.
    pub fn start(&mut self, plan: Plan) -> Result<()> {
        let was_on = self.state.on;
        self.enter(plan).inspect_err(|_| {
            if !was_on || self.xray.is_none() {
                self.stop();
            }
        })
    }

    fn enter(&mut self, plan: Plan) -> Result<()> {
        if self.xray.is_none() {
            self.network = self.kernel.network()?;
        }
        let old = self.use_config(&plan.config)?;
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

        self.follow()?;
        self.test()?;
        // Connections through the old process live until the rules lead to the new one.
        self.end(old);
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
            let xray = self.xray.take();
            self.end(xray);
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
        kernel::restore(&mut self.state.settings);
        self.set_hardware_offload(true);
        let xray = self.xray.take();
        self.end(xray);
        self.since = None;
        self.retry = None;
        self.problem = None;
    }

    fn save(&mut self) {
        if let Err(e) = self.state.save() {
            self.log.say("Warning", format!("{e:#}"));
        }
    }

    /// Makes Xray work with `config`. Returns the process that is not needed any more.
    fn use_config(&mut self, config: &Value) -> Result<Option<Xray>> {
        if let Some(xray) = &mut self.xray {
            if xray.is(config) {
                return Ok(None);
            }
            if xray.can_become(config) {
                match xray.change_server(&self.program, config) {
                    Ok(()) => return Ok(None),
                    Err(e) => self.log.say("Warning", format!("cannot change the server in place: {e:#}")),
                }
            }
        }
        let new = self.launch(config)?;
        Ok(self.xray.replace(new))
    }

    fn launch(&mut self, config: &Value) -> Result<Xray> {
        self.turn = !self.turn;
        let directory = state::path(if self.turn { "run-1" } else { "run-0" });
        let xray = Xray::start(&self.program, config, directory, &mut |printed| self.log.add(printed))?;
        self.poll.add(&xray, XRAY)?;
        Ok(xray)
    }

    fn end(&mut self, xray: Option<Xray>) {
        if let Some(mut xray) = xray {
            if let Ok(traffic) = xray.traffic() {
                self.traffic += traffic;
            }
            xray.stop();
        }
    }

    /// Xray has printed something, or it is gone.
    pub fn hear_xray(&mut self) {
        let Some(xray) = &mut self.xray else { return };
        let mut printed = Vec::new();
        let alive = xray.read_output(&mut printed);
        self.log.add(&printed);
        if alive {
            return;
        }
        let mut xray = self.xray.take().unwrap();
        if xray.started.elapsed() > STABLE {
            self.failures = 0;
        }
        self.fail(xray.stop());
    }

    fn fail(&mut self, reason: String) {
        self.log.say("Error", &reason);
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
        self.follow_or_complain();
    }

    fn revive(&mut self) {
        self.retry = None;
        let Some(plan) = &self.state.plan else { return };
        let config = plan.config.clone();
        match self.launch(&config) {
            Ok(xray) => {
                self.xray = Some(xray);
                self.problem = None;
                self.follow_or_complain();
            }
            Err(e) => self.fail(format!("{e:#}")),
        }
    }

    /// The rules that fit the situation.
    fn policy(&self) -> Option<Policy> {
        let plan = self.state.plan.as_ref().filter(|_| self.state.on)?;
        if !plan.networks.include(self.network.kind) || (self.xray.is_none() && !plan.strict) {
            return None;
        }
        let ipv6 = |xray: &&Xray| xray.ipv6 && self.kernel.without_ipv6.is_none();
        Some(Policy {
            port: self.xray.as_ref().map(|xray| xray.port),
            port6: self.xray.as_ref().filter(ipv6).map(|xray| xray.port),
            users: self.users.clone(),
            only_users: plan.only_apps,
            hotspot: plan.hotspot,
            ipv6: plan.ipv6,
            quic: plan.quic,
            direct_ports: plan.direct_ports.clone(),
        })
    }

    fn follow(&mut self) -> Result<()> {
        let policy = self.policy();
        self.kernel.follow(policy.as_ref().map(|policy| (policy, &self.network)))
    }

    fn follow_or_complain(&mut self) {
        if let Err(e) = self.follow() {
            self.log.say("Error", format!("{e:#}"));
            self.problem = Some(format!("{e:#}"));
        }
    }

    /// Finds out whether connections really arrive at Xray. Once is enough, but it takes a network.
    fn test(&mut self) -> Result<()> {
        let Some(policy) = self.policy().filter(|_| !self.tested) else { return Ok(()) };
        // User 9999 is nobody on Android.
        let user = if policy.only_users { policy.users.first().map(|users| users.0) } else { Some(9999) };
        let Some(user) = user else { return Ok(()) };
        for (name, test) in [("TCP", probe::tcp as fn(Family, u32) -> Verdict), ("UDP", probe::udp)] {
            match test(Family::V4, user) {
                Verdict::Works => self.tested = true,
                Verdict::Broken(why) => bail!("the kernel does not hand over {name} connections: {why}"),
                Verdict::Unknown => {}
            }
            if policy.port6.is_some()
                && self.kernel.without_ipv6.is_none()
                && let Verdict::Broken(why) = test(Family::V6, user)
            {
                self.kernel.without_ipv6 = Some(format!("{name}: {why}"));
            }
        }
        self.follow()
    }

    /// Something about networks has changed.
    pub fn hear_network(&mut self) {
        self.look.get_or_insert_with(|| Instant::now() + CALM);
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
        let old = std::mem::replace(&mut self.network, network);
        if old.interface != self.network.interface {
            self.log.say("Info", format!("the network is now {}", self.network.interface.as_deref().unwrap_or("none")));
            // Connections to the server would stay on the old network until it is gone for good.
            let left: Vec<_> =
                old.addresses.into_iter().filter(|address| !self.network.addresses.contains(address)).collect();
            if let Err(e) = diag::close(USER, &left) {
                self.log.say("Info", format!("cannot close old connections: {e}"));
            }
        }
        self.follow()?;
        self.test()
    }

    /// Apps were installed or removed. Returns whether ours is still there.
    pub fn hear_packages(&mut self) -> bool {
        if !android::is_installed(android::APP) {
            return false;
        }
        if let Some(plan) = self.state.plan.as_ref().filter(|_| self.state.on) {
            self.users = users(plan);
            self.follow_or_complain();
        }
        true
    }

    /// When there is something to do again.
    pub fn deadline(&self) -> Option<Instant> {
        self.look.into_iter().chain(self.retry).min()
    }

    /// Does what is due.
    pub fn work(&mut self) {
        let due = |at: Option<Instant>| at.is_some_and(|at| at <= Instant::now());
        if due(self.look)
            && let Err(e) = self.look_around()
        {
            self.log.say("Error", format!("{e:#}"));
            self.problem = Some(format!("{e:#}"));
        }
        if due(self.retry) {
            self.revive();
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
        let mut traffic = xray.traffic()?;
        traffic += self.traffic;
        Ok(traffic)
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
