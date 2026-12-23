//! Decides what runs and which way connections take, from what the app asked for and what happens on
//! the phone.

use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use log::{debug, error, info, warn};
use serde::Serialize;

use crate::android;
use crate::journal;
use crate::network::{Kind, Network};
use crate::plan::{Mode, Plan};
use crate::process::{Program, hear};
use crate::root::{Root, Situation};
use crate::state::{self, State};
use crate::sys::Poll;
use crate::vpn::Vpn;
use crate::xray::{HIDDEN_ADDRESS, Inlet, Traffic, Xray};

/// Number of the output of Xray in [`Poll`].
pub const XRAY: u64 = 1;
/// The same for the one that has been replaced.
pub const OLD_XRAY: u64 = 7;

/// Many things change when the phone moves to another network. They are looked at once nothing has
/// happened for this long.
const CALM: Duration = Duration::from_millis(80);

/// Or once this much time has passed.
const RESTLESS: Duration = Duration::from_millis(500);

/// After it has worked for this long, earlier failures no longer count.
const STABLE: Duration = Duration::from_secs(60);

/// After this many failures in a row apps are no longer kept waiting for the next attempt.
const PATIENCE: u32 = 3;

const FIRST_BREAK: Duration = Duration::from_secs(5);
const LONGEST_BREAK: Duration = Duration::from_secs(600);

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
    wifi: Option<&'a str>,
    tethered: &'a [String],
    /// Why there is no proxy right now.
    problem: Option<&'a str>,
    without_ipv6: Option<&'a str>,
    /// The provider for private DNS, if apps find no names because it cannot be reached.
    silent_provider: Option<&'a str>,
}

/// What has been replaced, but still has connections.
enum Old {
    Process(Xray),
    /// A server, by the names that the current process has for it.
    Server(Vec<String>),
}

impl Old {
    /// Until when its connections may finish. Questions about names stay with a server as long as it is
    /// there, and it may have been replaced because it does not answer.
    fn end(&self) -> Instant {
        Instant::now() + Duration::from_secs(if matches!(self, Self::Server(_)) { 1 } else { 5 })
    }
}

/// How traffic gets into Xray.
pub enum Way {
    Root(Box<Root>),
    Vpn(Vpn),
}

impl Way {
    /// Whether `plan` is for this network. The rules of root are there before the phone has a network, so
    /// that nothing slips through. A VPN waits until it is clear that it can stay.
    fn is_for(&self, network: &Network, plan: &Plan) -> bool {
        let is_direct = network.wifi.as_ref().is_some_and(|name| plan.direct_wifi.contains(name));
        !is_direct && plan.networks.include(network.kind).unwrap_or(matches!(self, Self::Root(_)))
    }
}

pub struct Engine {
    poll: Rc<Poll>,
    program: Program,
    way: Way,
    state: State,
    since: Option<u64>,
    network: Network,
    xray: Option<Xray>,
    /// What was there before, and until when it may finish what it has begun.
    old: Option<(Old, Instant)>,
    /// Which of two directories the next Xray gets. While it takes over there are two of them.
    turn: bool,
    failures: u32,
    /// Since when everything works.
    fine: Option<Instant>,
    problem: Option<String>,
    retry: Option<Instant>,
    /// When to look at the network, and when to do so at the latest.
    look: Option<(Instant, Instant)>,
    /// What went through processes that have ended.
    traffic: Traffic,
}

impl Engine {
    /// `programs` is the directory with Xray.
    pub fn new(poll: Rc<Poll>, programs: &Path, way: Way, state: State) -> Result<Self> {
        if let Some(plan) = &state.plan {
            journal::limit(plan.log_level());
        }
        Ok(Self {
            poll,
            program: Program::open(programs, "xray")?,
            way,
            state,
            since: None,
            network: Network::default(),
            xray: None,
            old: None,
            turn: false,
            failures: 0,
            fine: None,
            problem: None,
            retry: None,
            look: None,
            traffic: Traffic::default(),
        })
    }

    /// Goes on where an earlier daemon stopped.
    pub fn resume(&mut self) {
        let dirty = if let Way::Root(root) = &mut self.way { root.is_dirty() } else { false };
        info!("before, the proxy was on: {}, and something is left of it: {dirty}", self.state.on);
        if self.state.resumes() {
            let plan = self.state.plan.clone().unwrap();
            if let Err(e) = self.enter(plan) {
                self.failures = PATIENCE;
                self.fail(format!("{e:#}"));
            }
        } else if self.state.on || dirty {
            self.stop();
        }
    }

    pub fn is_on(&self) -> bool {
        self.state.on
    }

    /// Switches the proxy on or changes how it works. If that fails, it goes on with the last plan.
    pub fn start(&mut self, plan: Plan) -> Result<()> {
        let old = self.state.plan.clone().filter(|_| self.state.on);
        self.enter(plan).inspect_err(|e| {
            error!("this plan does not work: {e:#}");
            if old.is_none_or(|old| self.enter(old).is_err()) {
                self.stop();
            }
        })
    }

    fn enter(&mut self, plan: Plan) -> Result<()> {
        journal::limit(plan.log_level());
        info!("{plan:?}");
        if let Way::Root(root) = &mut self.way
            && self.xray.is_none()
        {
            self.network = root.network()?;
        }
        if self.needs_xray(&plan) {
            self.open_way(&plan)?;
            self.use_config(&plan)?;
        }
        self.failures = 0;
        self.retry = None;
        self.problem = None;
        self.since.get_or_insert_with(uptime);
        if let Way::Root(root) = &mut self.way {
            root.prepare(&plan, &mut self.state);
        }
        self.state.plan = Some(plan);
        self.state.on = true;
        self.save();

        self.lead()?;
        if let Some((old, until)) = &mut self.old {
            // Only from now on it gets no new ones.
            *until = old.end();
        }
        self.fine = Some(Instant::now());
        Ok(())
    }

    pub fn stop(&mut self) {
        info!("the proxy is switched off");
        self.state.on = false;
        self.clear();
        self.save();
    }

    /// Makes room for another daemon, or for the phone to switch off.
    pub fn leave(&mut self) {
        let strict = self.state.on && self.state.plan.as_ref().is_some_and(|plan| plan.strict);
        if strict && matches!(self.way, Way::Root(_)) {
            info!("the rules stay, so apps have no network without the proxy");
            self.end_xray();
            let _ = self.follow();
        } else {
            self.clear();
        }
        self.save();
    }

    fn clear(&mut self) {
        match &mut self.way {
            Way::Root(root) => root.clear(&mut self.state),
            Way::Vpn(vpn) => vpn.close(),
        }
        self.end_xray();
        self.since = None;
        self.retry = None;
        self.problem = None;
    }

    fn save(&mut self) {
        // An app that has a VPN remembers by itself what it wants.
        if matches!(self.way, Way::Root(_))
            && let Err(e) = self.state.save()
        {
            warn!("{e:#}");
        }
    }

    /// Whether there is something to do for Xray. With root it is kept ready also for other networks.
    fn needs_xray(&self, plan: &Plan) -> bool {
        matches!(self.way, Way::Root(_)) || self.way.is_for(&self.network, plan)
    }

    /// A VPN has to be there before Xray starts, and Xray cannot move to another one.
    fn open_way(&mut self, plan: &Plan) -> Result<()> {
        // If the provider for private DNS did not answer, Android soon asks it only once in an hour. In
        // another VPN it does so at once.
        let is_stuck = self.network.silent.is_some();
        if let Way::Vpn(vpn) = &mut self.way
            && (is_stuck || !vpn.fits(plan))
        {
            vpn.open(plan)?;
            self.network.silent = None;
            self.end_xray();
        }
        Ok(())
    }

    /// Makes Xray work with the config in `plan`.
    fn use_config(&mut self, plan: &Plan) -> Result<()> {
        let config = &plan.config;
        if self.xray.as_ref().is_some_and(|xray| xray.is(config)) {
            return Ok(());
        }
        self.end_old();
        if let Some(xray) = self.xray.as_mut().filter(|xray| xray.can_become(config)) {
            match xray.change_server(&self.program, config) {
                Ok(old) => {
                    self.replaced(Old::Server(old));
                    return Ok(());
                }
                Err(e) => warn!("cannot change the server in place: {e:#}"),
            }
        }
        let new = self.launch(plan)?;
        if let Some(old) = self.xray.replace(new) {
            self.poll.renumber(&old.process, OLD_XRAY)?;
            if old.has_device {
                self.end(old);
            } else {
                self.replaced(Old::Process(old));
            }
        }
        Ok(())
    }

    fn replaced(&mut self, old: Old) {
        let until = old.end();
        self.old = Some((old, until));
    }

    fn launch(&mut self, plan: &Plan) -> Result<Xray> {
        self.end_old();
        if matches!(self.way, Way::Vpn(_)) || plan.mode == Mode::Tun {
            // Two of them would share the packets of the device.
            self.end_xray();
        }
        let (resolvers, inlet) = match &mut self.way {
            Way::Root(root) => (vec![root.resolver()?], root.inlet(plan.mode)?),
            Way::Vpn(vpn) => (self.network.resolvers(), Inlet::Vpn(vpn.device().context("there is no VPN")?)),
        };
        let directory = PathBuf::from(if self.turn { "run-1" } else { "run-0" });
        let xray = Xray::start(&self.program, &plan.config, directory, inlet, resolvers)?;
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
                    && let Err(e) = xray.forget(&self.program, &old)
                {
                    warn!("the old server may still be in use: {e:#}");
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

    /// Xray has printed something, or it is gone.
    pub fn hear_xray(&mut self) {
        let Some(xray) = &mut self.xray else { return };
        if let Some(end) = hear(&mut xray.process) {
            self.xray = None;
            self.fail(end);
        }
    }

    /// The same for the one that has been replaced.
    pub fn hear_old_xray(&mut self) {
        if let Some((Old::Process(xray), _)) = &mut self.old
            && hear(&mut xray.process).is_some()
        {
            self.old = None;
        }
    }

    /// The same for the program between the kernel and Xray.
    pub fn hear_bridge(&mut self) {
        if let Way::Root(root) = &mut self.way
            && let Some(end) = root.hear()
        {
            self.fail(end);
        }
    }

    /// There is something new about private DNS.
    pub fn hear_private_dns(&mut self) {
        if let Way::Root(root) = &mut self.way {
            root.hear_private_dns();
        }
    }

    fn fail(&mut self, reason: String) {
        if self.fine.take().is_some_and(|since| since.elapsed() > STABLE) {
            self.failures = 0;
        }
        self.failures += 1;
        error!("{reason} (failure {} in a row)", self.failures);
        // An app that has a VPN is there and sees the status.
        if self.failures == PATIENCE && matches!(self.way, Way::Root(_)) {
            android::tell_app(&reason);
        }
        self.problem = Some(reason);
        if self.failures < PATIENCE {
            return self.revive();
        }
        let longer = 2u32.saturating_pow(self.failures - PATIENCE);
        let pause = FIRST_BREAK.saturating_mul(longer).min(LONGEST_BREAK);
        warn!("there is no proxy for {pause:?}");
        self.retry = Some(Instant::now() + pause);
        // From now on apps go on without the proxy, or without a network if that is what the user wants.
        if let Err(e) = self.follow() {
            error!("{e:#}");
        }
    }

    fn revive(&mut self) {
        self.retry = None;
        match self.restart() {
            Ok(()) => {
                info!("the proxy works again");
                self.problem = None;
                self.fine = Some(Instant::now());
            }
            Err(e) => self.fail(format!("{e:#}")),
        }
    }

    /// Starts what is missing.
    fn restart(&mut self) -> Result<()> {
        let Some(plan) = self.state.plan.clone() else { return Ok(()) };
        if self.xray.is_none() && self.needs_xray(&plan) {
            self.open_way(&plan)?;
            self.xray = Some(self.launch(&plan)?);
        }
        self.lead()
    }

    /// Leads connections to Xray, and makes sure that they arrive.
    fn lead(&mut self) -> Result<()> {
        let now = situation(&self.way, &self.state, &self.network, &self.xray, self.retry);
        match &mut self.way {
            Way::Root(root) => root.lead(&now),
            Way::Vpn(_) => self.follow(),
        }
    }

    /// Makes the way fit the situation.
    fn follow(&mut self) -> Result<()> {
        let now = situation(&self.way, &self.state, &self.network, &self.xray, self.retry);
        let wanted = now.plan.is_some_and(|plan| now.xray.is_some() || plan.strict);
        match &mut self.way {
            Way::Root(root) => root.follow(&now)?,
            Way::Vpn(_) if wanted => {}
            // Nobody can tell yet whether the one of an earlier daemon is still good for something.
            Way::Vpn(Vpn::Unknown) if self.network.kind.is_none() => {}
            // A VPN that leads nowhere would leave apps without a network.
            Way::Vpn(vpn) => {
                info!("there is no VPN, as the proxy is not wanted here or does not work");
                vpn.close();
                self.end_xray();
            }
        }
        Ok(())
    }

    /// Something about networks has changed.
    pub fn hear_network(&mut self) {
        let now = Instant::now();
        let latest = self.look.map_or(now + RESTLESS, |(_, latest)| latest);
        self.look = Some((latest.min(now + CALM), latest));
    }

    fn look_around(&mut self) -> Result<()> {
        self.look = None;
        let Way::Root(root) = &mut self.way else { return Ok(()) };
        if !self.state.on {
            return Ok(());
        }
        let network = root.network()?;
        let Some(old) = self.move_to(network) else { return Ok(()) };
        // Connections to the server would stay on the old network until it is gone for good. IPv4 and
        // IPv6 do not always move at the same time, so the interface does not tell.
        let mut left = old.addresses;
        left.retain(|address| !self.network.addresses.contains(address));
        if !left.is_empty() && self.state.plan.as_ref().is_some_and(|plan| plan.mode == Mode::Bpf2socks) {
            // Its connections for DNS lead to a server of the old network.
            left.push(HIDDEN_ADDRESS.into());
        }
        if !left.is_empty()
            && let Some(xray) = &self.xray
            && let Err(e) = xray.close_connections(&left)
        {
            // Not every kernel can do that, but a new process does not have any.
            info!("Xray starts again, as its old connections cannot be closed: {e}");
            self.end_xray();
            return self.restart();
        }
        self.lead()
    }

    /// An app that has a VPN tells about the network, as without root only Android knows.
    pub fn use_network(&mut self, network: Network) {
        if matches!(self.way, Way::Root(_)) {
            return;
        }
        let Some(old) = self.move_to(network).filter(|_| self.state.on && self.retry.is_none()) else { return };
        // Connections may never leave the old network, and without root nobody can close them one by one.
        // When Xray ends, apps notice at once, and what they send waits for the next one.
        let moved = old.id.is_some_and(|id| self.network.id != Some(id));
        if moved || self.xray.as_ref().is_some_and(|xray| xray.is_cut_off(&self.network.resolvers())) {
            info!("Xray starts again for this network");
            self.end_xray();
        }
        if let Err(e) = self.restart() {
            self.fail(format!("{e:#}"));
        }
    }

    /// Returns the network from before. Without a connection everything stays as it is until there is
    /// one again.
    fn move_to(&mut self, network: Network) -> Option<Network> {
        if network.interface.is_none() && self.network.interface.is_some() {
            debug!("there is no network for the moment");
            return None;
        }
        let old = std::mem::replace(&mut self.network, network);
        if old != self.network {
            info!("{:?}", self.network);
        }
        Some(old)
    }

    /// Apps were installed or removed. Returns whether ours is still there.
    pub fn hear_packages(&mut self) -> bool {
        if !android::is_installed(android::APP) {
            return false;
        }
        if let (Way::Root(root), Some(plan), true) = (&mut self.way, &self.state.plan, self.state.on) {
            root.count_apps(plan);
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
                Some(plan) if !self.way.is_for(&self.network, plan) => "paused",
                Some(_) if self.xray.is_none() || self.problem.is_some() => "down",
                Some(_) => "on",
            },
            plan: plan.map(|plan| plan.id.as_str()),
            name: plan.map(|plan| plan.name.as_str()),
            since: self.since,
            interface: self.network.interface.as_deref(),
            kind: self.network.kind,
            wifi: self.network.wifi.as_deref(),
            tethered: &self.network.tethered,
            problem: self.problem.as_deref(),
            without_ipv6: if let Way::Root(root) = &self.way { root.without_ipv6() } else { None },
            silent_provider: match &self.way {
                Way::Root(root) => root.silent_provider(),
                Way::Vpn(_) => self.network.silent.as_deref(),
            },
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

    /// Our app is gone, so nothing of it may stay.
    pub fn vanish(&mut self) -> Result<()> {
        self.stop();
        std::fs::remove_dir_all(state::DIRECTORY).context("cannot clean up")
    }
}

/// After too many failures it takes a break. Until then nothing goes to Xray, whether it runs or not.
fn situation<'a>(
    way: &Way,
    state: &'a State,
    network: &'a Network,
    xray: &'a Option<Xray>,
    retry: Option<Instant>,
) -> Situation<'a> {
    Situation {
        plan: state.plan.as_ref().filter(|plan| state.on && way.is_for(network, plan)),
        xray: xray.as_ref().filter(|_| retry.is_none()),
        network,
    }
}

/// Milliseconds since the phone was switched on, like Android's `SystemClock.elapsedRealtime()`.
fn uptime() -> u64 {
    let mut time: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut time) };
    time.tv_sec as u64 * 1000 + time.tv_nsec as u64 / 1_000_000
}
