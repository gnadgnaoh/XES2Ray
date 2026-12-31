//! What survives a restart of the daemon or the phone.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::network::{Kind, Place};
use crate::plan::Plan;

/// Where the daemon works if it is root. Nobody else can look inside `/data/adb`.
pub const DIRECTORY: &str = "/data/adb/xes2ray";

/// Where one of its files is, for those that are somewhere else.
pub fn path(name: &str) -> PathBuf {
    Path::new(DIRECTORY).join(name)
}

const FILE: &str = "state.json";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredHabit {
    pub place: Place,
    pub best: Option<String>,
    pub used: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredPush {
    pub server: String,
    pub kind: Option<Kind>,
    pub interval_ms: u64,
    #[serde(default)]
    pub probe_after: u16,
    #[serde(default)]
    pub updated_s: u64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// The last thing the app asked for.
    pub plan: Option<Plan>,
    /// Whether it is meant to be on.
    pub on: bool,
    /// Identifies the time since the phone was switched on.
    boot: String,
    /// Kernel settings as they were before we changed them.
    pub settings: BTreeMap<String, String>,
    /// The same for Android's hotspot shortcut.
    pub hardware_offload: Option<String>,
    /// Remembered per-place server habits.
    pub habits: Vec<StoredHabit>,
    /// Learned per-(server, network kind) FCM heartbeat intervals.
    pub push: Vec<StoredPush>,
}

impl State {
    pub fn load() -> Self {
        let read = || -> Result<Self> { Ok(serde_json::from_slice(&fs::read(path(FILE))?)?) };
        let mut state = read().unwrap_or_default();
        if state.boot != boot() {
            // The kernel has started over with its own settings.
            state.settings.clear();
        }
        state
    }

    /// Whether to go on without being asked: after a crash, or after a restart of the phone if the
    /// user wants that.
    pub fn resumes(&self) -> bool {
        self.is_on() || self.on && self.plan.as_ref().is_some_and(|plan| plan.autostart)
    }

    /// Whether it has been switched on since the phone was.
    pub fn is_on(&self) -> bool {
        self.on && self.plan.is_some() && self.boot == boot()
    }

    pub fn save(&mut self) -> Result<()> {
        self.boot = boot();
        let temporary = path("state.new");
        let mut file = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&temporary)?;
        file.write_all(&serde_json::to_vec(self)?)?;
        file.sync_all()?;
        fs::rename(temporary, path(FILE)).context("cannot save the state")
    }
}

fn boot() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().to_owned()
}
