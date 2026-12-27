//! Decides what runs and which way connections take, from what the app asked for and what happens on
//! the phone.

use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use log::{debug, error, info, warn};
use serde::Serialize;

use crate::android;
use crate::core::{self, Core, Cores, HIDDEN_ADDRESS, Traffic};
use crate::journal;
use crate::network::{Kind, Network, Place};
use crate::plan::{Make, Mode, Plan};
use crate::process::hear;
use crate::root::{Root, Situation};
use crate::state::{self, State};
use crate::sys::Poll;
use crate::vpn::Vpn;

/// Number of the output of the core in [`Poll`].
pub const CORE: u64 = 1;
/// The same for the one that has been replaced.
pub const OLD_CORE: u64 = 7;
/// The same for bpf2socks or hev.
pub const BRIDGE: u64 = 5;

/// Many things change when the phone moves to another network. They are looked at once nothing has
/// happened for this long.
const CALM: Duration = Duration::from_millis(80);

/// Or once this much time has passed.
const RESTLESS: Duration = Duration::from_millis(500);

/// After it has worked for this long, earlier failures no longer count.
const STABLE: Duration = Duration::from_secs(60);

/// After this many failures in a row apps are no longer kept waiting for the next attempt.
const PATIENCE: u32 = 3;

/// It remembers so many places where the phone has been.
const PLACES: usize = 20;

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
    core: Option<Make>,
    /// What went wrong in the core, although it goes on.
    mistake: Option<&'a str>,
    /// Why there is no proxy right now.
    problem: Option<&'a str>,
    without_ipv6: Option<&'a str>,
    /// The provider for private DNS, if apps find no names because it cannot be reached.
    silent_provider: Option<&'a str>,
}

/// What has been replaced, but still has connections.
enum Old {
    Process(Box<Core>),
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

/// How traffic gets into the core.
pub enum Way {
    Root(Box<Root>),
    Vpn(Box<Vpn>),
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
    cores: Cores,
    way: Way,
    state: State,
    since: Option<u64>,
    network: Network,
    core: Option<Core>,
    /// What was there before, and until when it may finish what it has begun.
    old: Option<(Old, Instant)>,
    /// Which of two directories the next core gets. While it takes over there are two of them.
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
    /// Which of several servers was in use at each place. They need not all work everywhere.
    habits: Vec<(Place, String)>,
}

/// What went through the proxy and past it, and the server in use if there are several.
#[derive(Serialize)]
pub struct Numbers {
    #[serde(flatten)]
    traffic: Traffic,
    server: Option<String>,
}

impl Engine {
    /// `programs` is the directory with the cores.
    pub fn new(poll: Rc<Poll>, programs: &Path, way: Way, state: State) -> Result<Self> {
        if let Some(plan) = &state.plan {
            journal::limit(plan.log_level());
        }
        Ok(Self {
            poll,
            cores: Cores::open(programs)?,
            way,
            state,
            since: None,
            network: Network::default(),
            core: None,
            old: None,
            turn: false,
            failures: 0,
            fine: None,
            problem: None,
            retry: None,
            look: None,
            traffic: Traffic::default(),
            habits: Vec::new(),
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
        if self.state.plan.as_ref().is_none_or(|old| core::best(&old.config) != core::best(&plan.config)) {
            // The user wants another server.
            self.habits.clear();
        }
        if let Way::Root(root) = &mut self.way
            && self.core.is_none()
        {
            self.network = root.network()?;
        }
        if self.needs_core(&plan) {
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
            self.end_core();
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
        self.end_core();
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

    /// Whether there is something to do for the core. With root it is kept ready also for other networks.
    fn needs_core(&self, plan: &Plan) -> bool {
        matches!(self.way, Way::Root(_)) || self.way.is_for(&self.network, plan)
    }

    /// A VPN has to be there before the core starts, and Xray cannot move to another one.
    fn open_way(&mut self, plan: &Plan) -> Result<()> {
        // If the provider for private DNS did not answer, Android soon asks it only once in an hour. In
        // another VPN it does so at once.
        let is_stuck = self.network.silent.is_some();
        if let Way::Vpn(vpn) = &mut self.way
            && (is_stuck || !vpn.fits(plan))
        {
            vpn.open(plan)?;
            self.network.silent = None;
            self.end_core();
        }
        Ok(())
    }

    /// Makes the core work with the config in `plan`.
    fn use_config(&mut self, plan: &Plan) -> Result<()> {
        let (config, make) = (&plan.config, plan.core);
        self.cores.check(plan)?;
        if self.core.as_ref().is_some_and(|core| core.make == make && core.is(config)) {
            return Ok(());
        }
        self.end_old();
        if let Some(core) = self.core.as_mut().filter(|core| core.make == make && core.can_become(config)) {
            match core.change_server(config) {
                Ok(old) => {
                    if !old.is_empty() {
                        self.replaced(Old::Server(old));
                    }
                    return Ok(());
                }
                Err(e) => warn!("cannot change the server in place: {e:#}"),
            }
        }
        let new = self.launch(plan)?;
        if let Some(old) = self.core.replace(new) {
            self.poll.renumber(&old.process, OLD_CORE)?;
            // In a VPN the kernel would lead some of the new connections to the old one.
            if old.has_device || matches!(self.way, Way::Vpn(_)) {
                self.end(old);
            } else {
                self.replaced(Old::Process(Box::new(old)));
            }
        }
        Ok(())
    }

    fn replaced(&mut self, old: Old) {
        let until = old.end();
        self.old = Some((old, until));
    }

    fn launch(&mut self, plan: &Plan) -> Result<Core> {
        let make = plan.core;
        self.end_old();
        if make == Make::Xray && matches!(plan.mode, Mode::Tun | Mode::Vpn) {
            // Two of them would share the packets of the device.
            self.end_core();
        }
        let (resolvers, inlet) = match &mut self.way {
            Way::Root(root) => (vec![root.resolver()?], root.inlet(plan.mode, make)?),
            Way::Vpn(vpn) => (self.network.dns.clone(), vpn.inlet(make)?),
        };
        let directory = PathBuf::from(if self.turn { "run-1" } else { "run-0" });
        let used = habit(&self.habits, &self.network.place());
        let core = Core::start(&self.cores, make, &plan.config, directory, inlet, resolvers, used)?;
        self.poll.add(&core.process, CORE)?;
        self.turn = !self.turn;
        Ok(core)
    }

    fn end_core(&mut self) {
        if let Some(core) = self.core.take() {
            self.end(core);
        }
        self.end_old();
    }

    fn end_old(&mut self) {
        match self.old.take() {
            Some((Old::Process(core), _)) => self.end(*core),
            Some((Old::Server(old), _)) => {
                if let Some(core) = &self.core
                    && let Err(e) = core.forget(&old)
                {
                    warn!("the old server may still be in use: {e:#}");
                }
            }
            None => {}
        }
    }

    fn end(&mut self, core: Core) {
        if let Ok((traffic, _)) = core.numbers() {
            self.traffic += traffic;
        }
    }

    /// The core has printed something, or it is gone.
    pub fn hear_core(&mut self) {
        let Some(core) = &mut self.core else { return };
        if let Some(end) = hear(&mut core.process) {
            self.core = None;
            self.fail(end);
        }
    }

    /// The same for the one that has been replaced.
    pub fn hear_old_core(&mut self) {
        if let Some((Old::Process(core), _)) = &mut self.old
            && hear(&mut core.process).is_some()
        {
            self.old = None;
        }
    }

    /// The same for the program between the kernel and the core.
    pub fn hear_bridge(&mut self) {
        let end = match &mut self.way {
            Way::Root(root) => root.hear(),
            Way::Vpn(vpn) => vpn.hear(),
        };
        if let Some(end) = end {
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
        if self.core.is_none() && self.needs_core(&plan) {
            self.open_way(&plan)?;
            self.cores.check(&plan)?;
            self.core = Some(self.launch(&plan)?);
        }
        self.lead()
    }

    /// Leads connections to the core, and makes sure that they arrive.
    fn lead(&mut self) -> Result<()> {
        let now = situation(&self.way, &self.state, &self.network, &self.core, self.retry);
        match &mut self.way {
            Way::Root(root) => root.lead(&now),
            Way::Vpn(_) => self.follow(),
        }
    }

    /// Makes the way fit the situation.
    fn follow(&mut self) -> Result<()> {
        let now = situation(&self.way, &self.state, &self.network, &self.core, self.retry);
        let wanted = now.plan.is_some_and(|plan| now.core.is_some() || plan.strict);
        match &mut self.way {
            Way::Root(root) => root.follow(&now)?,
            Way::Vpn(vpn) if wanted => {
                if let Some(core) = now.core {
                    vpn.follow(core, &self.poll, BRIDGE)?;
                }
            }
            Way::Vpn(vpn) if vpn.is_unknown() && self.network.kind.is_none() => {}
            // A VPN that leads nowhere would leave apps without a network.
            Way::Vpn(vpn) => {
                info!("there is no VPN, as the proxy is not wanted here or does not work");
                vpn.close();
                self.end_core();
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
        if old.place() != self.network.place()
            && let (Some(core), Some(name)) = (&self.core, habit(&self.habits, &self.network.place()))
            && let Err(e) = core.go_on_with(name)
        {
            warn!("the core stays with its server: {e:#}");
        }
        // Connections to the server would stay on the old network until it is gone for good. IPv4 and
        // IPv6 do not always move at the same time, so the interface does not tell.
        let mut left = old.addresses;
        left.retain(|address| !self.network.addresses.contains(address));
        if !left.is_empty() && self.state.plan.as_ref().is_some_and(|plan| plan.mode == Mode::Bpf2socks) {
            // Its connections for DNS lead to a server of the old network.
            left.push(HIDDEN_ADDRESS.into());
        }
        if !left.is_empty()
            && let Some(core) = &self.core
            && let Err(e) = core.close_connections(&left)
        {
            // Not every kernel can do that, but a new process does not have any.
            info!("the core starts again, as its old connections cannot be closed: {e}");
            self.end_core();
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
        // When the core ends, apps notice at once.
        let moved = old.id.is_some_and(|id| self.network.id != Some(id));
        let resolvers = self.network.dns.clone();
        let mut old = self.core.take_if(|core| moved || core.is_cut_off(&resolvers));
        if old.is_some() {
            info!("the core starts again for this network");
        }
        // What apps send waits in the device for the next one. Without a device this one has to be there until then.
        if let Some(core) = old.take_if(|core| core.has_device) {
            self.end(core);
        }
        let result = self.restart();
        if let Some(core) = old {
            self.end(core);
        }
        if let Err(e) = result {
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
        if network.place() != self.network.place()
            && let Some(name) = self.core.as_ref().and_then(Core::used)
        {
            let place = self.network.place();
            self.habits.retain(|habit| habit.0 != place);
            self.habits.truncate(PLACES - 1);
            self.habits.insert(0, (place, name));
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
                Some(_) if self.core.is_none() || self.problem.is_some() => "down",
                Some(_) => "on",
            },
            plan: plan.map(|plan| plan.id.as_str()),
            name: plan.map(|plan| plan.name.as_str()),
            since: self.since,
            interface: self.network.interface.as_deref(),
            kind: self.network.kind,
            wifi: self.network.wifi.as_deref(),
            tethered: &self.network.tethered,
            core: self.core.as_ref().map(|core| core.make),
            mistake: self.core.as_ref().and_then(|core| core.process.mistake.as_deref()),
            problem: self.problem.as_deref(),
            without_ipv6: if let Way::Root(root) = &self.way { root.without_ipv6() } else { None },
            silent_provider: match &self.way {
                Way::Root(root) => root.silent_provider(),
                Way::Vpn(_) => self.network.silent.as_deref(),
            },
        }
    }

    /// What went through the proxy and past it since the daemon started.
    pub fn numbers(&self) -> Result<Numbers> {
        let core = self.core.as_ref().context("the core does not run")?;
        let (now, used) = core.numbers()?;
        let mut traffic = self.traffic;
        traffic += now;
        if let Some((Old::Process(old), _)) = &self.old {
            traffic += old.numbers()?.0;
        }
        Ok(Numbers { traffic, server: used.map(|name| core::id(&name).to_owned()) })
    }

    /// Our app is gone, so nothing of it may stay.
    pub fn vanish(&mut self) -> Result<()> {
        self.stop();
        std::fs::remove_dir_all(state::DIRECTORY).context("cannot clean up")
    }
}

/// The server that was in use at `place`, or else the last one that was in use anywhere.
fn habit<'a>(habits: &'a [(Place, String)], place: &Place) -> Option<&'a str> {
    habits.iter().find(|habit| habit.0 == *place).or(habits.first()).map(|habit| &*habit.1)
}

/// After too many failures it takes a break. Until then nothing goes to the core, whether it runs or not.
fn situation<'a>(
    way: &Way,
    state: &'a State,
    network: &'a Network,
    core: &'a Option<Core>,
    retry: Option<Instant>,
) -> Situation<'a> {
    Situation {
        plan: state.plan.as_ref().filter(|plan| state.on && way.is_for(network, plan)),
        core: core.as_ref().filter(|_| retry.is_none()),
        network,
    }
}

/// Milliseconds since the phone was switched on, like Android's `SystemClock.elapsedRealtime()`.
fn uptime() -> u64 {
    let mut time: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut time) };
    time.tv_sec as u64 * 1000 + time.tv_nsec as u64 / 1_000_000
}
