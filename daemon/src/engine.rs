//! Decides what runs and which way connections take, from what the app asked for and what happens on
//! the phone.

use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use log::{debug, error, info, warn};
use serde::Serialize;

use crate::android;
use crate::core::{self, Core, HIDDEN_ADDRESS, Traffic};
use crate::diag::Connection;
use crate::journal;
use crate::network::{Kind, Network, Place};
use crate::plan::{Mode, Plan};
use crate::process::{Program, hear};
use crate::push::Push;
use crate::root::{Root, Situation};
use crate::sim::Sims;
use crate::state::{self, State, StoredHabit};
use crate::sys::Poll;
use crate::vpn::Vpn;

/// Number of the output of the core in [`Poll`].
pub const CORE: u64 = 1;
/// The same for the one that has been replaced.
pub const OLD_CORE: u64 = 7;
/// The same for bpf2socks.
pub const BRIDGE: u64 = 5;
/// FCM push flow events reported by the core.
pub const PUSH_EVENTS: u64 = 8;
/// Kernel `CLOCK_BOOTTIME_ALARM` timer for push heartbeats.
pub const PUSH_ALARM: u64 = 9;

/// Many things change when the phone moves to another network. They are looked at once nothing has
/// happened for this long.
const CALM: Duration = Duration::from_millis(80);

/// Or once this much time has passed.
const RESTLESS: Duration = Duration::from_millis(500);

/// After it has worked for this long, earlier failures no longer count.
const STABLE: Duration = Duration::from_secs(60);

/// After this many failures in a row apps are no longer kept waiting for the next attempt.
const PATIENCE: u32 = 3;

/// Why nothing goes anywhere if a SIM card must only use its own server. The app knows these words.
const UNKNOWN_SIM: &str = "Android does not tell yet which SIM card this network belongs to";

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
    /// What the app calls it. In some networks there is another one than usual.
    server: Option<&'a str>,
    /// When the proxy was switched on, on the clock that counts from the start of the phone.
    since: Option<u64>,
    interface: Option<&'a str>,
    kind: Option<Kind>,
    wifi: Option<&'a str>,
    tethered: &'a [String],
    /// What went wrong in the core, although it goes on.
    mistake: Option<&'a str>,
    /// Why there is no proxy right now.
    problem: Option<&'a str>,
    without_ipv6: Option<&'a str>,
    /// The provider for private DNS, if apps find no names because it cannot be reached.
    silent_provider: Option<&'a str>,
    /// The device of a VPN of someone else.
    other_vpn: Option<&'a str>,
}

/// What has been replaced, but still has connections.
enum Old {
    Process(Box<Core>),
    /// A server, by the names that the current process has for it.
    Server(Vec<String>),
}

impl Old {
    /// Until when its connections may finish.
    fn end(&self) -> Instant {
        Instant::now()
            + Duration::from_secs(match self {
                // Nothing comes from its device any more, and apps notice when it ends.
                Self::Process(core) if core.has_device() => 0,
                Self::Process(_) => 5,
                // Questions about names stay with it as long as it is there, and it may have been replaced because it
                // does not answer.
                Self::Server(_) => 1,
            })
    }
}

/// How traffic gets into the core.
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
    program: Rc<Program>,
    way: Way,
    state: State,
    /// What the plan comes down to in this network.
    here: Option<Plan>,
    since: Option<u64>,
    network: Network,
    sims: Sims,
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
    habits: Vec<Habit>,
    push: Push,
    online: bool,
    fallback_mode: Option<Mode>,
}

struct Habit {
    place: Place,
    /// The server that the user wants there, for which others may stand in.
    best: Option<String>,
    used: String,
}

/// What went through the proxy and past it, and the server in use if there are several.
#[derive(Serialize)]
pub struct Numbers {
    #[serde(flatten)]
    traffic: Traffic,
    server: Option<String>,
}

impl Engine {
    /// `programs` is the directory with the core.
    pub fn new(poll: Rc<Poll>, programs: &Path, way: Way, mut state: State) -> Result<Self> {
        if let Some(plan) = &mut state.plan {
            journal::limit(plan.log_level());
            core::renew(plan);
        }
        let mut push = Push::new(poll.clone(), matches!(way, Way::Root(_)) && Path::new("/system/bin/cmd").exists());
        push.load(&state.push);
        let habits: Vec<Habit> = state
            .habits
            .iter()
            .take(PLACES)
            .cloned()
            .map(|h| Habit { place: h.place, best: h.best, used: h.used })
            .collect();
        Ok(Self {
            poll,
            program: core::open(programs)?,
            way,
            state,
            here: None,
            since: None,
            network: Network::default(),
            sims: Sims::default(),
            core: None,
            old: None,
            turn: false,
            failures: 0,
            fine: None,
            problem: None,
            retry: None,
            look: None,
            traffic: Traffic::default(),
            habits,
            push,
            online: false,
            fallback_mode: None,
        })
    }

    /// Goes on where an earlier daemon stopped.
    pub fn resume(&mut self) {
        let dirty = if let Way::Root(root) = &mut self.way { root.is_dirty() } else { false };
        info!("before, the proxy was on: {}, and something is left of it: {dirty}", self.state.on);
        if self.state.resumes() {
            let plan = self.state.plan.clone().unwrap();
            if let Err(e) = self.enter_with_fallback(plan.clone(), None) {
                let mut reason = format!("{e:#}");
                let mut recovered = false;
                if matches!(self.way, Way::Root(_))
                    && (reason.starts_with("the kernel ") || reason.starts_with("this kernel "))
                {
                    let mut next = plan.mode.simpler();
                    while let Some(mode) = next {
                        warn!("headless fallback from {:?} to {mode:?}: {reason}", plan.mode);
                        match self.enter_with_fallback(plan.clone(), Some(mode)) {
                            Ok(()) => {
                                android::tell_app(&format!("Fell back from {:?} to {mode:?}: {reason}", plan.mode));
                                recovered = true;
                                break;
                            }
                            Err(next_err) => {
                                reason = format!("{next_err:#}");
                                if !(reason.starts_with("the kernel ") || reason.starts_with("this kernel ")) {
                                    break;
                                }
                                next = mode.simpler();
                            }
                        }
                    }
                }
                if !recovered {
                    if self.here.is_none() {
                        // It is still what the user wants, so it is tried again. The rules are as strict as ever.
                        let here = plan.at(&self.network);
                        self.adopt(plan, here, None);
                    }
                    // Apps do not wait for that, but the user gets to know it.
                    self.failures = PATIENCE - 1;
                    self.fail(reason);
                }
            }
        } else if self.state.on || dirty {
            self.stop();
        }
    }

    pub fn is_on(&self) -> bool {
        self.state.on
    }

    /// Switches the proxy on or changes how it works. If that fails, it goes on with the last plan.
    pub fn start(&mut self, mut plan: Plan) -> Result<()> {
        core::renew(&mut plan);
        let old_fallback = rollback_mode(self.state.on, self.fallback_mode);
        let old = self.state.plan.clone().filter(|_| self.state.on);
        self.enter_with_fallback(plan, None).inspect_err(|e| {
            error!("this plan does not work: {e:#}");
            if old.is_none_or(|old| self.enter_with_fallback(old, old_fallback).is_err()) {
                self.stop();
            }
        })
    }

    fn enter_with_fallback(&mut self, plan: Plan, fallback: Option<Mode>) -> Result<()> {
        journal::limit(plan.log_level());
        info!("{plan:?}");
        if self.state.plan.as_ref().is_some_and(|old| core::best(&old.config) == core::best(&plan.config)) {
            self.remember();
        } else {
            // The user wants another server.
            self.habits.clear();
        }
        if let Way::Root(root) = &mut self.way
            && self.core.is_none()
        {
            self.network = root.network()?;
            self.online = self.network.interface.is_some();
        }
        self.look_at_sim(&plan);
        let here = apply_fallback(plan.at(&self.network), fallback);
        if self.needs_core(&here) {
            self.open_way(&here)?;
            self.use_config(&here)?;
        }
        self.failures = 0;
        self.retry = None;
        self.problem = None;
        self.adopt(plan, here, fallback);
        self.lead()?;
        if let Some((old, until)) = &mut self.old {
            // Only from now on it gets no new ones.
            *until = old.end();
        }
        self.fine = Some(Instant::now());
        Ok(())
    }

    /// From now on `plan` is what the user wants, and `here` what it comes down to.
    fn adopt(&mut self, plan: Plan, here: Plan, fallback: Option<Mode>) {
        self.since.get_or_insert_with(uptime);
        if let Way::Root(root) = &mut self.way {
            root.prepare(&here, &mut self.state);
        }
        self.state.plan = Some(plan);
        self.here = Some(here);
        self.fallback_mode = fallback;
        self.state.on = true;
        self.save();
    }

    /// Finds out whose mobile network the phone is in, if that makes a difference for `plan`. An app that has a VPN
    /// tells that by itself.
    fn look_at_sim(&mut self, plan: &Plan) {
        if matches!(self.way, Way::Vpn(_)) {
            return;
        }
        if plan.needs_carrier() {
            self.sims.tell(&mut self.network);
        } else {
            self.sims.rest();
            (self.network.carrier, self.network.unsure) = (None, false);
        }
    }

    pub fn stop(&mut self) {
        info!("the proxy is switched off");
        self.state.on = false;
        self.fallback_mode = None;
        self.clear();
        self.save();
    }

    /// Makes room for another daemon, or for the phone to switch off.
    pub fn leave(&mut self) {
        let strict = self.state.on && self.here.as_ref().is_some_and(|plan| plan.strict);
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
        self.sims.rest();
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

    /// A VPN has to be there before the core starts.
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
        let config = &plan.config;
        core::check(&self.program, plan)?;
        if self.core.as_ref().is_some_and(|core| core.is(config)) {
            return Ok(());
        }
        self.end_old();
        if let Some(core) = self.core.as_mut().filter(|core| core.can_become(config)) {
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
        if plan.mode.has_device() && self.core.as_ref().is_some_and(Core::has_device) {
            // Each of them would only get some of the packets. What apps send until the next one is there waits for it.
            self.end_core();
        }
        let new = self.launch(plan)?;
        if let Some(old) = self.core.replace(new) {
            self.poll.renumber(&old.process, OLD_CORE)?;
            self.replaced(Old::Process(Box::new(old)));
        }
        Ok(())
    }

    fn replaced(&mut self, old: Old) {
        let until = old.end();
        self.old = Some((old, until));
    }

    fn launch(&mut self, plan: &Plan) -> Result<Core> {
        self.end_old();
        let (resolvers, inlet) = match &mut self.way {
            Way::Root(root) => (vec![root.resolver()?], root.inlet(plan.mode)?),
            Way::Vpn(vpn) => (self.network.dns.clone(), vpn.inlet()?),
        };
        let directory = PathBuf::from(if self.turn { "run-1" } else { "run-0" });
        let used = habit(&self.habits, &self.network.place(), core::best(&plan.config));
        let push = self.push.next_channel();
        let core = Core::start(self.program.clone(), &plan.config, directory, inlet, resolvers, used, push)?;
        self.poll.add(&core.process, CORE)?;
        self.turn = !self.turn;
        Ok(core)
    }

    fn end_core(&mut self) {
        self.push.reset_active();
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
            self.push.reset_active();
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

    pub fn hear_push(&mut self) {
        self.push.hear_events(self.network.kind);
        if self.push.take_dirty() {
            self.state.push = self.push.export();
            self.save();
        }
    }

    pub fn hear_push_alarm(&mut self) {
        self.push.hear_alarm(self.state.on && self.core.is_some(), self.online);
    }

    /// The device woke from a long Deep Sleep (>10 min); refresh learned network state and stale pools.
    pub fn hear_wake(&mut self) {
        if self.state.on
            && let Some(core) = &self.core
            && let Err(e) = core.on_network_change()
        {
            debug!("core did not refresh after deep sleep: {e:#}");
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
        let Some(plan) = self.here.clone() else { return Ok(()) };
        if self.core.as_ref().is_some_and(|core| !core.is(&plan.config)) {
            // It leads to the server of another network. Until the next one is there nothing goes anywhere.
            self.end_core();
        }
        if self.core.is_none() && self.needs_core(&plan) {
            self.open_way(&plan)?;
            core::check(&self.program, &plan)?;
            self.core = Some(self.launch(&plan)?);
        }
        self.lead()
    }

    /// Leads connections to the core, and makes sure that they arrive.
    fn lead(&mut self) -> Result<()> {
        let now = situation(&self.way, wanted(&self.state, &self.here), &self.network, &self.core, self.retry);
        match &mut self.way {
            Way::Root(root) => root.lead(&now),
            Way::Vpn(_) => self.follow(),
        }
    }

    /// Makes the way fit the situation.
    fn follow(&mut self) -> Result<()> {
        let now = situation(&self.way, wanted(&self.state, &self.here), &self.network, &self.core, self.retry);
        let wanted = now.plan.is_some_and(|plan| now.core.is_some() || plan.strict);
        match &mut self.way {
            Way::Root(root) => root.follow(&now)?,
            Way::Vpn(vpn) if wanted || vpn.is_unknown() && self.network.kind.is_none() => {}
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
        let mut network = root.network().inspect_err(|_| self.sims.postpone())?;
        self.online = network.interface.is_some();
        if self.state.plan.as_ref().is_some_and(Plan::needs_carrier) {
            self.sims.tell(&mut network);
        }
        let before = self.here.clone();
        let Some(old) = self.move_to(network) else { return Ok(()) };
        if self.here != before {
            info!("the user wants something else in this network: {:?}", self.here);
            let config = |plan: &Option<Plan>| plan.as_ref().map(|plan| plan.config.clone());
            if config(&self.here) != config(&before) {
                return self.restart();
            }
        }
        let best = self.here.as_ref().and_then(|plan| core::best(&plan.config));
        if old.place() != self.network.place()
            && let Some(core) = &self.core
        {
            if let Err(e) = core.on_network_change() {
                debug!("core did not reset on network change: {e:#}");
            }
            if let Some(name) = habit(&self.habits, &self.network.place(), best)
                && let Err(e) = core.go_on_with(name)
            {
                warn!("the core stays with its server: {e:#}");
            }
        }
        // Those of bpf2socks for DNS lead to a server of the old network.
        let is_bridge = self.state.plan.as_ref().is_some_and(|plan| plan.mode == Mode::Bpf2socks);
        let leaves_bridge = is_bridge && old.is_left(&self.network);
        // Connections to the server would stay on the old network until it is gone for good. IPv4 and
        // IPv6 do not always move at the same time, so the interface does not tell.
        let is_lost = |connection: &Connection| {
            leaves_bridge && connection.source == HIDDEN_ADDRESS
                || old.loses(connection.source, connection.network(), &self.network)
        };
        if old.has_lost(&self.network)
            && let Some(core) = &self.core
            && let Err(e) = core.close_connections(is_lost)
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
        self.online = network.interface.is_some();
        let Some(old) = self.move_to(network).filter(|_| self.state.on && self.retry.is_none()) else { return };
        // Connections may never leave the old network, and without root nobody can close them one by one.
        // When the core ends, apps notice at once.
        let moved = old.id.is_some_and(|id| self.network.id != Some(id));
        if self.core.as_ref().is_some_and(|core| moved || core.is_cut_off(&self.network.dns)) {
            info!("the core starts again for this network");
            self.end_core();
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
        if network != self.network {
            self.remember();
        }
        let old = std::mem::replace(&mut self.network, network);
        if old.kind != self.network.kind {
            self.push.on_network_change();
        }
        self.here = self.state.plan.as_ref().map(|plan| apply_fallback(plan.at(&self.network), self.fallback_mode));
        if old != self.network {
            info!("{:?}", self.network);
        }
        Some(old)
    }

    /// Which server is in use where the phone is. The next core begins with it, also if it takes over right here.
    fn remember(&mut self) {
        if let Some(name) = self.core.as_ref().and_then(Core::used) {
            let place = self.network.place();
            let best = self.here.as_ref().and_then(|plan| core::best(&plan.config)).map(str::to_owned);
            self.habits.retain(|habit| habit.place != place);
            self.habits.truncate(PLACES - 1);
            self.habits.insert(0, Habit { place, best, used: name });
            let stored: Vec<StoredHabit> = self
                .habits
                .iter()
                .map(|habit| StoredHabit {
                    place: habit.place.clone(),
                    best: habit.best.clone(),
                    used: habit.used.clone(),
                })
                .collect();
            if stored != self.state.habits {
                self.state.habits = stored;
                self.save();
            }
        }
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
        let tether = if let Way::Root(root) = &self.way { root.tether_due() } else { None };
        let push = self.push.init_due().filter(|_| self.state.on);
        let look = self.look.map(|(at, _)| at).into_iter().chain(self.sims.due().filter(|_| self.state.on)).min();
        look.into_iter().chain(self.retry).chain(grace).chain(tether).chain(push).min()
    }

    /// Does what is due.
    pub fn work(&mut self) {
        let due = |at: Option<Instant>| at.is_some_and(|at| at <= Instant::now());
        if (due(self.look.map(|(at, _)| at)) || self.state.on && due(self.sims.due()))
            && let Err(e) = self.look_around()
        {
            self.fail(format!("{e:#}"));
        }
        if let Way::Root(root) = &mut self.way
            && due(root.tether_due())
        {
            root.retry_tether();
        }
        if due(self.retry) {
            self.revive();
        }
        if due(self.old.as_ref().map(|(_, until)| *until)) {
            self.end_old();
        }
        if self.state.on && due(self.push.init_due()) && self.push.retry_init() {
            self.attach_push();
        }
    }

    /// Hands the newly opened push channel to a core that started before Google Play was ready.
    fn attach_push(&mut self) {
        let Some(plan) = self.here.clone() else { return };
        if self.core.is_none() || self.retry.is_some() {
            return;
        }
        self.remember();
        self.end_old();
        if plan.mode.has_device() && self.core.as_ref().is_some_and(Core::has_device) {
            self.end_core();
            if let Err(e) = self.restart() {
                self.fail(format!("{e:#}"));
            }
            return;
        }
        match self.launch(&plan) {
            Ok(new) => {
                if let Some(old) = self.core.replace(new) {
                    if let Err(e) = self.poll.renumber(&old.process, OLD_CORE) {
                        warn!("cannot keep old core during push handoff: {e:#}");
                        self.end(old);
                    } else {
                        self.replaced(Old::Process(Box::new(old)));
                    }
                }
                if let Err(e) = self.lead() {
                    self.fail(format!("{e:#}"));
                    return;
                }
                if let Some((old, until)) = &mut self.old {
                    *until = old.end();
                }
            }
            Err(e) => warn!("core will pick up push heartbeat on next start: {e:#}"),
        }
    }

    pub fn status(&self) -> Status<'_> {
        let plan = wanted(&self.state, &self.here);
        Status {
            state: match plan {
                None => "off",
                Some(plan) if !self.way.is_for(&self.network, plan) => "paused",
                Some(plan) if self.core.is_none() || self.problem.is_some() || plan.waits => "down",
                Some(_) => "on",
            },
            plan: plan.map(|plan| plan.id.as_str()),
            name: plan.map(|plan| plan.name.as_str()),
            server: plan.and_then(|plan| core::best(&plan.config)).map(core::id),
            since: self.since,
            interface: self.network.interface.as_deref(),
            kind: self.network.kind,
            wifi: self.network.wifi.as_deref(),
            tethered: &self.network.tethered,
            mistake: self.core.as_ref().and_then(|core| core.process.mistake.as_deref()),
            problem: self.problem.as_deref().or(plan.filter(|plan| plan.waits).map(|_| UNKNOWN_SIM)),
            without_ipv6: if let Way::Root(root) = &self.way { root.without_ipv6() } else { None },
            silent_provider: match &self.way {
                Way::Root(root) => root.silent_provider(),
                Way::Vpn(_) => self.network.silent.as_deref(),
            },
            other_vpn: self.network.vpns.first().map(|vpn| vpn.interface.as_str()),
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

/// The server that was in use for the `best` one at `place`, or else the last one that was so anywhere.
fn habit<'a>(habits: &'a [Habit], place: &Place, best: Option<&str>) -> Option<&'a str> {
    let mut habits = habits.iter().filter(|habit| habit.best.as_deref() == best).peekable();
    let last = habits.peek().copied();
    habits.find(|habit| habit.place == *place).or(last).map(|habit| &*habit.used)
}

/// What the user wants here while the proxy is on.
fn wanted<'a>(state: &State, here: &'a Option<Plan>) -> Option<&'a Plan> {
    here.as_ref().filter(|_| state.on)
}

/// After too many failures it takes a break. Until then nothing goes to the core, whether it runs or not.
fn situation<'a>(
    way: &Way,
    plan: Option<&'a Plan>,
    network: &'a Network,
    core: &'a Option<Core>,
    retry: Option<Instant>,
) -> Situation<'a> {
    let waits = plan.is_some_and(|plan| plan.waits);
    Situation {
        plan: plan.filter(|plan| way.is_for(network, plan)),
        core: core.as_ref().filter(|_| retry.is_none() && !waits),
        network,
    }
}

/// Returns the fallback mode to restore when rolling back to a previously active plan.
fn rollback_mode(old_active: bool, old_fallback: Option<Mode>) -> Option<Mode> {
    old_active.then_some(old_fallback).flatten()
}

/// Applies a temporary runtime fallback mode without mutating the user's saved plan.
fn apply_fallback(mut plan: Plan, fallback: Option<Mode>) -> Plan {
    if let Some(mode) = fallback {
        core::adapt_mode(&mut plan, mode);
    }
    plan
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
    use serde_json::json;

    #[test]
    fn fallback_mode_applies_to_runtime_plan_without_mutating_saved_plan() {
        let config = json!({
            "inbounds": [
                { "tag": "tproxy4", "listen": "127.0.0.1", "protocol": "tunnel", "sniffing": { "enabled": true } },
                { "tag": "metrics", "protocol": "tunnel" },
            ]
        });
        let saved: Plan = serde_json::from_value(json!({
            "id": "p1",
            "name": "orig",
            "config": config,
            "mode": "tproxy",
            "ipv6": true,
            "quic": true,
        }))
        .unwrap();
        let original_config = saved.config.clone();

        let runtime = apply_fallback(saved.at(&Network::default()), Some(Mode::Redirect));
        assert_eq!(runtime.mode, Mode::Redirect);
        assert_eq!(runtime.config["inbounds"][0]["tag"], "redirect4");
        assert_eq!(saved.mode, Mode::Tproxy);
        assert_eq!(saved.config, original_config);
        assert_eq!(apply_fallback(saved.at(&Network::default()), None).mode, Mode::Tproxy);
    }

    #[test]
    fn rollback_preserves_active_fallback_mode() {
        assert_eq!(rollback_mode(true, Some(Mode::Redirect)), Some(Mode::Redirect));
        assert_eq!(rollback_mode(true, None), None);
        assert_eq!(rollback_mode(false, Some(Mode::Redirect)), None);
    }
}
