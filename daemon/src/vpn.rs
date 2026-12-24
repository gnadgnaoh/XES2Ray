//! Leads the traffic of apps into the core without root. The app opens a VPN, and the core gets what comes
//! out of its device: Xray reads that itself, and for ours hev does it.

use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use log::info;
use serde::Serialize;
use serde_json::Value;

use crate::core::{Core, Inlet};
use crate::journal;
use crate::plan::{Make, Plan};
use crate::process::{Program, hear};
use crate::server::{frame, take_message};
use crate::sys::{self, Poll};
use crate::tunnel::Tunnel;

/// Where the app waits for someone to ask for a VPN.
const DOOR: &str = "vpn.sock";

/// Android may take its time if it is busy.
const PATIENCE: Duration = Duration::from_secs(10);

/// What the app has to know to open a VPN.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Wish {
    apps: Vec<String>,
    only_apps: bool,
    ipv6: bool,
}

impl Wish {
    fn of(plan: &Plan) -> Self {
        Self { apps: plan.apps.clone(), only_apps: plan.only_apps, ipv6: plan.ipv6 }
    }
}

pub struct Vpn {
    state: State,
    hev: Program,
    /// It stays when there is another process of our core.
    tunnel: Option<Tunnel>,
}

/// The app opens the VPN, and has its device open just as we do. So there is a VPN also while a daemon that
/// has crashed gets replaced: apps have to wait then, but nothing gets past it.
enum State {
    /// There may be one of an earlier daemon.
    Unknown,
    Open {
        device: OwnedFd,
        wish: Wish,
    },
    Closed,
}

impl Vpn {
    /// `programs` is the directory with hev.
    pub fn new(programs: &Path) -> Result<Self> {
        Ok(Self { state: State::Unknown, hev: Program::open(programs, "hev", &journal::DAEMON)?, tunnel: None })
    }

    /// Whether the VPN is there and as `plan` wants it.
    pub fn fits(&self, plan: &Plan) -> bool {
        matches!(&self.state, State::Open { wish, .. } if *wish == Wish::of(plan))
    }

    /// Whether nobody can tell yet if the VPN of an earlier daemon is still good for something.
    pub fn is_unknown(&self) -> bool {
        matches!(self.state, State::Unknown)
    }

    fn device(&self) -> Result<BorrowedFd<'_>> {
        if let State::Open { device, .. } = &self.state { Ok(device.as_fd()) } else { bail!("there is no VPN") }
    }

    /// How connections get into a new core.
    pub fn inlet(&mut self, make: Make) -> Result<Inlet<'_>> {
        if make == Make::Xray {
            // Both would read from the device.
            self.tunnel = None;
            return Ok(Inlet::Vpn(self.device()?));
        }
        let known = self.tunnel.as_ref().and_then(|tunnel| Some((tunnel.socks, tunnel.login.clone()?)));
        Ok(Inlet::Login(known))
    }

    /// Makes sure that what apps send gets to `core`.
    pub fn follow(&mut self, core: &Core, poll: &Poll, number: u64) -> Result<()> {
        let is_there = |tunnel: &Tunnel| tunnel.socks == core.port && tunnel.login == core.login;
        if !core.has_device && !self.tunnel.as_ref().is_some_and(is_there) {
            self.tunnel = None;
            let tunnel = Tunnel::start(&self.hev, self.device()?, core.port, core.login.clone())?;
            poll.add(&tunnel, number)?;
            self.tunnel = Some(tunnel);
        }
        Ok(())
    }

    /// Hev has printed something, or it is gone. Then this returns how it ended.
    pub fn hear(&mut self) -> Option<String> {
        let end = hear(&mut self.tunnel.as_mut()?.process)?;
        self.tunnel = None;
        Some(end)
    }

    /// Has the app open a VPN. If we have one, this is another one, and Android ends the first. Otherwise
    /// it may be the one of an earlier daemon.
    pub fn open(&mut self, plan: &Plan) -> Result<()> {
        let wish = Wish::of(plan);
        let mut message = serde_json::to_value(&wish)?;
        message["another"] = matches!(self.state, State::Open { .. }).into();
        info!("the app has to open a VPN: {message}");
        let device = ask(&message).and_then(|device| device.context("the app did not pass it on"));
        let device = device.context("there is no VPN")?;
        info!("the VPN is {:?}", sys::device_name(&device));
        self.tunnel = None;
        self.state = State::Open { device, wish };
        Ok(())
    }

    /// Once also the core has closed the device, apps have the network that they had before.
    pub fn close(&mut self) {
        self.tunnel = None;
        if !matches!(self.state, State::Closed) {
            let answer = ask(&Value::Null);
            info!("the app has to close the VPN: {answer:?}");
            self.state = if answer.is_ok() { State::Closed } else { State::Unknown };
        }
    }
}

/// Tells the app what kind of VPN there has to be, or null if there should be none. The answer has no
/// content, but may come with a device, unless it is about what has gone wrong.
fn ask(message: &Value) -> Result<Option<OwnedFd>> {
    let mut app = UnixStream::connect(DOOR).context("the app does not answer")?;
    app.write_all(&frame(message))?;
    let end = Instant::now() + PATIENCE;
    let (mut answer, mut device) = (Vec::new(), None);
    loop {
        if let Some(message) = take_message(&mut answer)? {
            return match serde_json::from_slice(&message)? {
                Value::String(problem) => bail!(problem),
                _ => Ok(device),
            };
        }
        let (count, passed) = sys::receive(&app, &mut answer, end).context("the app does not answer")?;
        device = passed.or(device);
        if count == 0 {
            bail!("the app has gone");
        }
    }
}
