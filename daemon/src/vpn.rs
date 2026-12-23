//! Leads the traffic of apps into Xray without root. The app opens a VPN, and Xray gets its device.

use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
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
#[derive(Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct Wish {
    apps: Vec<String>,
    only_apps: bool,
    ipv6: bool,
}

impl Wish {
    fn of(plan: &Plan) -> Self {
        Self { apps: plan.apps.clone(), only_apps: plan.only_apps, ipv6: plan.ipv6 }
    }
}

#[derive(Default)]
pub struct Vpn {
    /// The device of the VPN, which lasts as long as someone has it open.
    device: Option<OwnedFd>,
    wish: Option<Wish>,
}

impl Vpn {
    pub fn device(&self) -> Option<BorrowedFd<'_>> {
        self.device.as_ref().map(AsFd::as_fd)
    }

    /// Whether the VPN is there and as `plan` wants it.
    pub fn fits(&self, plan: &Plan) -> bool {
        self.device.is_some() && self.wish.as_ref() == Some(&Wish::of(plan))
    }

    /// Has the app open a VPN. Android ends the one from before.
    pub fn open(&mut self, plan: &Plan) -> Result<()> {
        let wish = Wish::of(plan);
        self.device = Some(ask(&wish).context("there is no VPN")?);
        self.wish = Some(wish);
        Ok(())
    }

    /// Once Xray has closed the device, too, apps have the network that they had before.
    pub fn close(&mut self) {
        self.device = None;
    }
}

/// The answer is either the device, along with a message without content, or what has gone wrong.
fn ask(wish: &Wish) -> Result<OwnedFd> {
    let mut app = UnixStream::connect(DOOR).context("the app does not answer")?;
    app.write_all(&frame(&serde_json::to_value(wish)?))?;
    let end = Instant::now() + PATIENCE;
    let (mut answer, mut device) = (Vec::new(), None);
    loop {
        if let Some(message) = take_message(&mut answer)? {
            return match serde_json::from_slice(&message)? {
                Value::String(problem) => bail!(problem),
                _ => device.context("the app did not pass it on"),
            };
        }
        let (count, passed) = sys::receive(&app, &mut answer, end).context("the app does not answer")?;
        device = passed.or(device);
        if count == 0 {
            bail!("the app has gone");
        }
    }
}
