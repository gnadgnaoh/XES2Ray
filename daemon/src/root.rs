//! Leads the traffic of the phone into the core with the rights of root: by the firewall alone, through a
//! device of our own, or by bpf2socks with the firewall's help.

use std::net::SocketAddr;
use std::path::Path;
use std::rc::Rc;

use anyhow::{Context, Result, bail};
use log::{debug, error, warn};

use crate::bridge::{self, Bridge, Task};
use crate::core::{Core, Inlet, USER};
use crate::engine::BRIDGE;
use crate::firewall::{Entrance, Policy};
use crate::journal;
use crate::kernel::{self, Kernel};
use crate::names::Names;
use crate::network::Network;
use crate::other_vpn::Together;
use crate::plan::{Mode, Plan};
use crate::private_dns::{self, Watch};
use crate::probe::{self, Verdict};
use crate::process::{Program, hear};
use crate::route::Family;
use crate::state::State;
use crate::sys::Poll;
use crate::tun::Device;
use crate::{android, diag, tether};

/// Number of what there is to say about private DNS in [`Poll`].
pub const PRIVATE_DNS: u64 = 6;

/// What decides about the way of connections.
pub struct Situation<'a> {
    /// None if the proxy is not wanted on this network.
    pub plan: Option<&'a Plan>,
    /// None if it cannot take connections.
    pub core: Option<&'a Core>,
    pub network: &'a Network,
}

pub struct Root {
    poll: Rc<Poll>,
    program: Program,
    kernel: Kernel,
    bridge: Option<Bridge>,
    /// It stays when there is another process of the core.
    device: Option<Device>,
    /// Answers the questions of the core.
    names: Option<Names>,
    /// User IDs of the apps in the plan.
    users: Vec<(u32, u32)>,
    /// The mode in which connections have proven to arrive at the core.
    tested: Option<Mode>,
    /// The network on which connections go through the proxy.
    leads: Option<u32>,
    /// The network on which Android has asked for names through the proxy with this plan.
    asks: Option<u32>,
    /// None once apps find names there, and Android knows that the network works.
    watch: Option<Watch>,
}

impl Root {
    /// `programs` is the directory with bpf2socks.
    pub fn new(poll: Rc<Poll>, programs: &Path) -> Result<Self> {
        Ok(Self {
            poll,
            program: Program::open(programs, "bpf2socks", &journal::DAEMON)?,
            kernel: Kernel::open()?,
            bridge: None,
            device: None,
            names: None,
            users: Vec::new(),
            tested: None,
            leads: None,
            asks: None,
            watch: None,
        })
    }

    /// Whether a daemon that did not end well has left something behind.
    pub fn is_dirty(&mut self) -> bool {
        self.kernel.is_dirty()
    }

    /// Looks at the phone's connections.
    pub fn network(&mut self) -> Result<Network> {
        let network = self.kernel.network()?;
        if self.kernel.stale {
            // Someone has removed the rules, and may have done the same to the programs of bpf2socks.
            self.bridge = None;
        }
        Ok(network)
    }

    /// Why IPv6 cannot go through the proxy, if there is a reason.
    pub fn without_ipv6(&self) -> Option<&str> {
        self.kernel.without_ipv6.as_deref()
    }

    /// How connections get into a new core.
    pub fn inlet(&mut self, mode: Mode) -> Result<Inlet> {
        if mode != Mode::Tun {
            // Bpf2socks only knows one port.
            return Ok(Inlet::Ports(self.bridge.as_ref().map(|bridge| bridge.task.socks)));
        }
        let device = match self.device.take().filter(Device::is_there) {
            Some(device) => device,
            None => {
                // The routes of the last one have gone with it.
                self.kernel.stale = true;
                Device::open()?
            }
        };
        Ok(Inlet::Device(self.device.insert(device).packets()?))
    }

    /// Who tells the core about names that it has to know before the proxy works.
    pub fn resolver(&mut self) -> Result<SocketAddr> {
        let names = match self.names.take() {
            Some(names) => names,
            None => Names::serve().context("cannot answer questions about names")?,
        };
        Ok(self.names.insert(names).address)
    }

    /// The provider for private DNS, if it cannot be reached through the proxy.
    pub fn silent_provider(&self) -> Option<&str> {
        self.watch.as_ref()?.silent.as_deref()
    }

    /// Prepares the phone for `plan`. `state` remembers how things were before.
    pub fn prepare(&mut self, plan: &Plan, state: &mut State) {
        // With another server names may be there at once.
        if !self.watch.as_ref().is_some_and(Watch::hurry) {
            // Everything that Android has learned through the last server may be different with this one.
            (self.watch, self.asks) = (None, None);
        }
        if self.tested != Some(plan.mode) {
            // What does not work with IPv6 in one mode may do so in another.
            self.kernel.without_ipv6 = None;
        }
        self.count_apps(plan);
        kernel::tune(&mut state.settings, plan.mode == Mode::Tun);
        set_hardware_offload(!plan.hotspot, state);
    }

    /// Finds out which users the apps in `plan` are.
    pub fn count_apps(&mut self, plan: &Plan) {
        let mut apps = plan.apps.clone();
        if !plan.only_apps {
            // Our app tests servers itself, and that has to work without the proxy.
            apps.push(android::APP.to_owned());
        }
        self.users = android::users_of(&apps);
        debug!("{} apps are the users {:?}", apps.len(), self.users);
    }

    /// Leads connections to the core, and makes sure that they arrive.
    pub fn lead(&mut self, now: &Situation) -> Result<()> {
        self.follow(now)?;
        self.test(now)
    }

    /// Makes the programs that the core needs and the rules fit the situation.
    pub fn follow(&mut self, now: &Situation) -> Result<()> {
        let task = self.task(now);
        let needed = task.is_some();
        if let Some(task) = task.filter(|task| self.bridge.as_ref().is_none_or(|bridge| bridge.task != *task)) {
            // There can only be one, and what slips through in between is refused.
            self.bridge = None;
            let bridge = Bridge::start(&self.program, task)?;
            self.poll.add(&bridge, BRIDGE)?;
            self.bridge = Some(bridge);
            self.tested = None;
        }
        if let Some(bridge) = &mut self.bridge {
            bridge.follow(now.network)?;
        }
        let policy = self.policy(now);
        self.kernel.follow(policy.as_ref().map(|policy| (policy, now.network)))?;
        if !needed {
            self.end_bridge();
        }
        if now.plan.is_some_and(|plan| plan.mode != Mode::Tun) {
            self.device = None;
        }
        let leads = if now.plan.is_some() && now.core.is_some() { now.network.id } else { None };
        let led = std::mem::replace(&mut self.leads, leads);
        if let (Some(policy), Some(network)) = (policy, leads.filter(|_| leads != led)) {
            end_attempts(&policy, network);
        }
        self.renew_names(leads)
    }

    /// Android remembers names, and those it could not find for up to a day. What it has learned
    /// without the proxy is not true with it, and the other way round.
    fn renew_names(&mut self, asks: Option<u32>) -> Result<()> {
        let before = std::mem::replace(&mut self.asks, asks);
        let Some(network) = asks.or(before).filter(|_| before != asks) else { return Ok(()) };
        debug!("Android's answers about names used the proxy on network {before:?}, and now do so on {asks:?}");
        android::forget_names(network);
        if asks.is_none() {
            if self.watch.take().is_some() && android::has_private_dns() {
                private_dns::start_over();
            }
        } else if !self.watch.as_ref().is_some_and(Watch::follow) {
            // Otherwise it goes on, as it remembers what it has tried.
            let watch = Watch::start()?;
            self.poll.add(&watch, PRIVATE_DNS)?;
            self.watch = Some(watch);
        }
        Ok(())
    }

    /// There is something new about private DNS.
    pub fn hear_private_dns(&mut self) {
        self.watch = self.watch.take().and_then(|mut watch| watch.hear().then_some(watch));
    }

    pub fn tether_due(&self) -> Option<std::time::Instant> {
        self.kernel.tether_due()
    }

    pub fn retry_tether(&mut self) {
        self.kernel.retry_tether();
    }

    /// What bpf2socks has to do, if it is needed.
    fn task(&self, now: &Situation) -> Option<Task> {
        let plan = now.plan.filter(|plan| plan.mode == Mode::Bpf2socks)?;
        let core = now.core?;
        Some(Task {
            socks: core.port?,
            users: self.users.clone(),
            only_users: plan.only_apps,
            hotspot: plan.hotspot,
            ipv6: plan.ipv6 && core.ipv6 && self.kernel.without_ipv6.is_none(),
        })
    }

    /// The rules that fit the situation.
    fn policy(&self, now: &Situation) -> Option<Policy> {
        let plan = now.plan?;
        let ipv6 = now.core.is_some_and(|core| core.ipv6) && self.kernel.without_ipv6.is_none();
        let entrance = match (plan.mode, now.core.map(|core| core.port)) {
            (Mode::Tproxy, Some(Some(port))) => Entrance::Tproxy { port, ipv6 },
            (Mode::Redirect, Some(Some(port))) => Entrance::Redirect { port, ipv6 },
            (Mode::Tun, Some(None)) => Entrance::Device { ipv6 },
            (Mode::Bpf2socks, Some(Some(_))) => {
                self.bridge.as_ref().map_or(Entrance::Closed, |bridge| Entrance::Bridge { port: bridge.port })
            }
            _ => Entrance::Closed,
        };
        (entrance != Entrance::Closed || plan.strict).then(|| Policy {
            entrance,
            users: self.users.clone(),
            only_users: plan.only_apps,
            hotspot: plan.hotspot,
            ipv6: plan.ipv6,
            quic: plan.quic,
            // Bpf2socks takes the connections of apps before the kernel looks for a way.
            together: if plan.mode == Mode::Bpf2socks { Together::Before } else { plan.together },
            holds_vpns: plan.only,
        })
    }

    /// Finds out whether connections really arrive at the core. Once is enough, but it takes a network.
    fn test(&mut self, now: &Situation) -> Result<()> {
        let mode = now.plan.map(|plan| plan.mode);
        let Some(policy) = self.policy(now).filter(|_| self.tested != mode) else { return Ok(()) };
        // Nobody on Android has the ID 9999. The VPN of someone else usually is only for the first user of the phone.
        let nobody = if now.network.vpns.is_empty() { 9999 } else { 109_999 };
        let user = if policy.only_users { policy.users.first().map(|users| users.0) } else { Some(nobody) };
        let Some(user) = user.filter(|_| policy.entrance != Entrance::Closed) else { return Ok(()) };
        if policy.only_users && policy.together != Together::Before && !now.network.vpns.is_empty() {
            debug!("the test could go into the VPN of someone else, so it has to wait");
            return Ok(());
        }
        let mut works = true;
        // Bpf2socks asks all DNS servers through a few connections, and in each of them the core sends what it
        // cannot answer itself to the server that was the first. That must not be the one of the test.
        let udp_port = if policy.uses_bridge() { probe::PORT } else { 53 };
        let test = |(name, test, port): (&str, probe::Test, u16), family| {
            let ask = || {
                let verdict = test(family, user, port);
                debug!("{name} over {family:?} as user {user}: {verdict:?}");
                verdict
            };
            // On a busy phone one of them may come to nothing.
            match ask() {
                Verdict::Broken(_) => ask(),
                verdict => verdict,
            }
        };
        for probe in [("TCP", probe::tcp as _, probe::PORT), ("UDP", probe::udp as _, udp_port)] {
            let (name, ..) = probe;
            match test(probe, Family::V4) {
                Verdict::Works => {}
                // Some kernels count wrong when programs go, and then ignore the next ones. The app knows these words.
                Verdict::Broken(why) if self.bridge.take().is_some() => {
                    bail!("the kernel ignores bpf2socks ({name}: {why})")
                }
                Verdict::Broken(why) => bail!("the kernel does not hand over {name} connections: {why}"),
                Verdict::Unknown => works = false,
            }
            if policy.ipv6
                && self.kernel.without_ipv6.is_none()
                && let Verdict::Broken(why) = test(probe, Family::V6)
            {
                warn!("IPv6 cannot use the proxy: {why}");
                self.kernel.without_ipv6 = Some(format!("{name}: {why}"));
            }
        }
        if works {
            self.tested = mode;
        }
        self.follow(now)
    }

    /// Bpf2socks has printed something, or it is gone. Then this returns how it ended.
    pub fn hear(&mut self) -> Option<String> {
        let end = hear(&mut self.bridge.as_mut()?.process)?;
        self.bridge = None;
        Some(end)
    }

    /// Leaves the phone as it was before.
    pub fn clear(&mut self, state: &mut State) {
        // Without the core the rules would leave apps without a network.
        for _ in 0..3 {
            match self.kernel.follow(None) {
                Ok(()) => break,
                Err(e) => error!("cannot remove the rules: {e:#}"),
            }
        }
        self.end_bridge();
        self.device = None;
        self.names = None;
        self.leads = None;
        let _ = self.renew_names(None);
        kernel::restore(&mut state.settings);
        set_hardware_offload(true, state);
    }

    fn end_bridge(&mut self) {
        self.bridge = None;
        if let Err(e) = bridge::clean_up(&self.program) {
            error!("cannot remove what bpf2socks has left: {e:#}");
        }
    }
}

/// What has begun to connect without the proxy goes on without it. If nobody answers there, that takes up to
/// two minutes. Only then Android finds that the provider for private DNS does not answer, does without it for a
/// while, and does not know that it can be reached by now. So this ends at once, and the next try gets through.
fn end_attempts(policy: &Policy, network: u32) {
    let uses_proxy = |uid| policy.users.iter().any(|users| (users.0..=users.1).contains(&uid)) == policy.only_users;
    let result = diag::close(|connection| {
        let is_outside = connection.uid != USER && !connection.source.is_loopback();
        // Android would ask past the proxy as long as it has a connection.
        let is_asking = private_dns::is_try(connection);
        (is_asking || is_outside && !connection.answered && uses_proxy(connection.uid))
            && !connection.is_elsewhere(network)
    });
    if let Err(e) = result {
        debug!("what has begun without the proxy goes on: {e}");
    }
}

/// Android's shortcut through the modem's hardware. It would lead hotspot clients past the proxy.
fn set_hardware_offload(allowed: bool, state: &mut State) {
    let wanted = match (allowed, &state.hardware_offload) {
        (false, None) => "1".to_owned(),
        (true, Some(before)) => before.clone(),
        _ => return,
    };
    match tether::set_hardware_offload(&wanted) {
        Ok(before) => state.hardware_offload = (!allowed).then_some(before),
        Err(e) => warn!("cannot change the hotspot's hardware shortcut: {e:#}"),
    }
}
