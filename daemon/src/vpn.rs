//! Leads the traffic of apps into Xray without root. The app opens a VPN, and Xray gets its device.

use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use log::info;
use serde::Serialize;
use serde_json::Value;

use crate::plan::Plan;
use crate::server::{frame, take_message};
use crate::sys;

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

/// The app opens the VPN, and has its device open just as we do. So there is a VPN also while a daemon that
/// has crashed gets replaced: apps have to wait then, but nothing gets past it.
#[derive(Default)]
pub enum Vpn {
    /// There may be one of an earlier daemon.
    #[default]
    Unknown,
    Open {
        device: OwnedFd,
        wish: Wish,
    },
    Closed,
}

impl Vpn {
    pub fn device(&self) -> Option<BorrowedFd<'_>> {
        if let Self::Open { device, .. } = self { Some(device.as_fd()) } else { None }
    }

    /// Whether the VPN is there and as `plan` wants it.
    pub fn fits(&self, plan: &Plan) -> bool {
        matches!(self, Self::Open { wish, .. } if *wish == Wish::of(plan))
    }

    /// Has the app open a VPN. If we have one, this is another one, and Android ends the first. Otherwise
    /// it may be the one of an earlier daemon.
    pub fn open(&mut self, plan: &Plan) -> Result<()> {
        let wish = Wish::of(plan);
        let mut message = serde_json::to_value(&wish)?;
        message["another"] = matches!(self, Self::Open { .. }).into();
        info!("the app has to open a VPN: {message}");
        let device = ask(&message).and_then(|device| device.context("the app did not pass it on"));
        let device = device.context("there is no VPN")?;
        info!("the VPN is {:?}", sys::device_name(&device));
        *self = Self::Open { device, wish };
        Ok(())
    }

    /// Once also Xray has closed the device, apps have the network that they had before.
    pub fn close(&mut self) {
        if !matches!(self, Self::Closed) {
            let answer = ask(&Value::Null);
            info!("the app has to close the VPN: {answer:?}");
            *self = if answer.is_ok() { Self::Closed } else { Self::Unknown };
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
