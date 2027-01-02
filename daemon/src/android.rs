//! What is special about living on Android: apps are users, and processes started by an app belong
//! to it until they leave.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;

use anyhow::Result;

use crate::sys::{self, check};

/// Package name of the app this belongs to.
pub const APP: &str = "io.github.gnadgnaoh.xes2ray";

const PACKAGES: &str = "/data/system/packages.list";

/// Each person with an account on the phone has a directory here, named after their number.
const PEOPLE: &str = "/data/user";

/// Distance between the user IDs of the same app for two people.
const PERSON: u32 = 100_000;

/// Ads inside of an app run as a user of their own since Android 13.
const APPS: std::ops::Range<u32> = 10_000..20_000;
const SANDBOX: u32 = 10_000;

/// Ranges of the user IDs that `packages` have, for everyone who uses the phone. Those that are not
/// installed are left out.
pub fn users_of(packages: &[String]) -> Vec<(u32, u32)> {
    let installed = installed(&fs::read_to_string(PACKAGES).unwrap_or_default());
    let apps: Vec<_> = packages.iter().filter_map(|package| installed.get(package)).copied().collect();
    ranges(&apps, &people())
}

/// Whether `package` is on the phone. True if there is no list to tell.
pub fn is_installed(package: &str) -> bool {
    fs::read_to_string(PACKAGES).map_or(true, |list| installed(&list).contains_key(package))
}

fn installed(list: &str) -> HashMap<String, u32> {
    list.lines()
        .filter_map(|line| {
            let mut fields = line.split(' ');
            Some((fields.next()?.to_owned(), fields.next()?.parse().ok()?))
        })
        .collect()
}

fn people() -> Vec<u32> {
    let mut people: Vec<u32> = fs::read_dir(PEOPLE)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .collect();
    if people.is_empty() {
        people.push(0);
    }
    people
}

fn ranges(apps: &[u32], people: &[u32]) -> Vec<(u32, u32)> {
    let mut users = Vec::new();
    for app in apps {
        for person in people {
            users.push(person * PERSON + app);
            if APPS.contains(app) {
                users.push(person * PERSON + app + SANDBOX);
            }
        }
    }
    users.sort_unstable();
    users.dedup();
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    for user in users {
        match ranges.last_mut() {
            Some((_, last)) if *last + 1 == user => *last = user,
            _ => ranges.push((user, user)),
        }
    }
    ranges
}

/// Tells when apps are installed or removed.
pub struct PackageWatch(OwnedFd);

impl PackageWatch {
    pub fn new() -> io::Result<Self> {
        let watch = Self(sys::owned(unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) })?);
        watch.look();
        Ok(watch)
    }

    /// The list is replaced by a new file each time, so the watch has to move along.
    fn look(&self) {
        let path = std::ffi::CString::new(PACKAGES).unwrap();
        let events = libc::IN_ATTRIB | libc::IN_CLOSE_WRITE | libc::IN_DELETE_SELF;
        // Without a list there is nothing to watch.
        unsafe { libc::inotify_add_watch(self.0.as_raw_fd(), path.as_ptr(), events) };
    }

    pub fn follow(&self) {
        let _ = sys::read_available(&self.0, &mut Vec::new());
        self.look();
    }
}

impl AsRawFd for PackageWatch {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

/// Makes this process independent of the app that started it, so that it is neither frozen nor
/// killed together with it.
pub fn leave_app() {
    unsafe {
        libc::setsid();
        if let Ok(namespace) = File::open("/proc/1/ns/mnt") {
            libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNS);
        }
        libc::umask(0o077);
        // Apps in the background get slow timers and a low priority, and pass both on.
        libc::prctl(libc::PR_SET_TIMERSLACK, 50_000);
        libc::setpriority(libc::PRIO_PROCESS, 0, 0);
    }
    let _ = std::env::set_current_dir("/");
    let _ = fs::write("/proc/self/oom_score_adj", "-1000");
    let me = std::process::id().to_string();
    for kind in ["cgroup", "cgroup2"] {
        for group in mounts(&mount_table(), kind) {
            let _ = fs::write(Path::new(group).join("cgroup.procs"), &me);
        }
    }
}

/// The control group that contains all processes, in the hierarchy that BPF programs go by.
pub fn all_processes() -> Option<PathBuf> {
    mounts(&mount_table(), "cgroup2").map(PathBuf::from).find(|path| path.exists())
}

fn mount_table() -> String {
    fs::read_to_string("/proc/self/mountinfo").unwrap_or_default()
}

/// Where filesystems of type `kind` are mounted.
fn mounts<'a>(table: &'a str, kind: &str) -> impl Iterator<Item = &'a str> {
    table.lines().filter_map(move |line| {
        let (mount, filesystem) = line.split_once(" - ")?;
        (filesystem.split(' ').next() == Some(kind)).then(|| mount.split(' ').nth(4)).flatten()
    })
}

/// Has the app show a notification. It may not be running, and then Android starts it.
pub fn tell_app(problem: &str) {
    let problem = problem.to_owned();
    // Until Android has done that, apps may be without a network.
    thread::spawn(move || broadcast(".ProblemReceiver", &["--es", "problem", &problem]));
}

/// Has the app look again whether the proxy is on, for its button in the quick settings.
pub fn wake_app() {
    broadcast(".system.LookReceiver", &[]);
}

fn broadcast(receiver: &str, extras: &[&str]) {
    let mut command = Command::new("cmd");
    command.args(["activity", "broadcast", "--include-stopped-packages"]);
    command.args(["-n", &format!("{APP}/{receiver}")]).args(extras);
    // Nothing depends on it.
    let _ = sys::run(&mut command, &[], Duration::from_secs(10));
}

const PUSH_WAKE_LOCK: &str = "xes2ray_push";
const PUSH_ACTION: &str = "com.google.android.intent.action.MCS_HEARTBEAT";

/// Whether `com.google.android.gms` handles `MCS_HEARTBEAT` right now (false on microG). It registers for that
/// while it runs, so the list of receivers from its manifest does not have it.
pub fn has_push_receiver() -> bool {
    let question = format!("dumpsys -t 4 activity broadcasts | grep -A 8 -F {PUSH_ACTION}:");
    sys::run(Command::new("sh").args(["-c", &question]), &[], Duration::from_secs(5))
        .is_ok_and(|out| has_receiver(&String::from_utf8_lossy(&out.stdout)))
}

fn has_receiver(list: &str) -> bool {
    let header = format!("{PUSH_ACTION}:");
    let mut lines = list.lines().map(str::trim);
    while lines.any(|line| line == header) {
        let mut own = lines.by_ref().take_while(|line| line.starts_with("BroadcastFilter{"));
        if own.any(|line| line.contains(" com.google.android.gms/")) {
            return true;
        }
    }
    false
}

/// Acquires a short kernel wake lock with an automatic timeout so Deep Sleep does not suspend mid-exchange.
pub fn hold_push_wake(timeout_ms: u64) {
    let timeout_ns = timeout_ms.clamp(3_000, 8_000).saturating_mul(1_000_000);
    let _ = fs::write("/sys/power/wake_lock", format!("{PUSH_WAKE_LOCK} {timeout_ns}"));
}

/// Asks Google Play Services to send an MCS heartbeat now, briefly holding a kernel wake lock with an
/// automatic timeout so Deep Sleep does not suspend the CPU mid-exchange.
pub fn push_heartbeat(timeout_ms: u64) {
    hold_push_wake(timeout_ms);
    thread::spawn(|| {
        let _ = Command::new("cmd")
            .args(["activity", "broadcast", "-a", PUSH_ACTION, "-p", "com.google.android.gms"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    });
}

/// Whether Android Battery Saver is currently active (`settings get global low_power == 1`).
pub fn is_battery_saver() -> bool {
    let mut command = Command::new("cmd");
    command.args(["settings", "get", "global", "low_power"]);
    sys::run(&mut command, &[], Duration::from_secs(1)).is_ok_and(|out| text(&out.stdout) == "1")
}

/// Releases the short wake lock early once the heartbeat reply has arrived.
pub fn release_push_wake() {
    let _ = fs::write("/sys/power/wake_unlock", PUSH_WAKE_LOCK);
}

/// Empties Android's memory for names on `network`. Before Android 11 nobody can do that.
pub fn forget_names(network: u32) {
    /// Number of `flushNetworkCache` in `IDnsResolver`, which never changes.
    const FLUSH: &str = "11";
    let mut command = Command::new("service");
    command.args(["call", "dnsresolver", FLUSH, "i32", &network.to_string()]);
    let _ = sys::run(&mut command, &[], Duration::from_secs(2));
}

/// For the log: what we are on this phone.
pub fn describe() -> String {
    let read = |path: &str| fs::read_to_string(path).unwrap_or_default().trim().trim_end_matches('\0').to_owned();
    let user = unsafe { libc::getuid() };
    format!("Linux {}, user {user}, {}", read("/proc/sys/kernel/osrelease"), read("/proc/self/attr/current"))
}

/// Whether private DNS exists in this version of Android. It does if there is nobody to ask.
pub fn has_private_dns() -> bool {
    const PIE: u32 = 28;
    static KNOWN: OnceLock<bool> = OnceLock::new();
    *KNOWN.get_or_init(|| {
        property("ro.build.version.sdk").map_or(true, |text| text.parse().is_ok_and(|version: u32| version >= PIE))
    })
}

/// What everyone on the phone can read under this `name`. That is empty if there is nothing.
pub fn property(name: &str) -> Result<String> {
    let output = sys::run(Command::new("getprop").arg(name), &[], Duration::from_secs(2))?;
    Ok(text(&output.stdout))
}

/// What Android has as `name` in its settings for the whole phone. That is "null" if there is nothing.
pub fn setting(name: &str) -> Result<String> {
    settings(&["get", "global", name])
}

/// Changes such a setting, or removes it if `value` is "null". Returns what was there before.
pub fn change_setting(name: &str, value: &str) -> Result<String> {
    let before = setting(name)?;
    if value == "null" {
        settings(&["delete", "global", name])?;
    } else if value != before {
        settings(&["put", "global", name, value])?;
    }
    Ok(before)
}

fn settings(arguments: &[&str]) -> Result<String> {
    let mut command = Command::new("cmd");
    let output = sys::run(command.arg("settings").args(arguments), &[], Duration::from_secs(10))?;
    Ok(text(&output.stdout))
}

fn text(output: &[u8]) -> String {
    String::from_utf8_lossy(output).trim().to_owned()
}

/// Asks this process to end when the one that started it does.
pub fn end_with_parent() -> io::Result<()> {
    check(unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) }).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn play_services_are_found_while_they_listen() {
        let list = |who: &str| {
            format!(
                "        com.google.android.intent.action.MCS_HEARTBEAT:
          BroadcastFilter{{1a2b3c 10123/u0 ReceiverList{{4d5e6f 1234 {who}/10123/u0 remote:7a8b9c}}}}
        com.example.OTHER:
          BroadcastFilter{{1a2b3d 10123/u0 ReceiverList{{4d5e70 1234 com.google.android.gms/10123/u0 remote:7a8b9d}}}}
"
            )
        };
        assert!(has_receiver(&list("com.google.android.gms")));
        assert!(!has_receiver(&list("com.example")));
        assert!(has_receiver(&(list("com.example") + &list("com.google.android.gms"))));
        // This only tells what somebody can do, not who listens.
        assert!(!has_receiver("  Action: \"com.google.android.intent.action.MCS_HEARTBEAT\"\n"));
        assert!(!has_receiver(""));
    }

    #[test]
    fn packages_are_found_with_their_user() {
        let list = "com.a 10123 0 /data/user/0/com.a default:targetSdkVersion=36 3003 0 1\nandroid 1000 0 /data/system platform none\n";
        let installed = installed(list);
        assert_eq!((installed["com.a"], installed["android"]), (10123, 1000));
    }

    #[test]
    fn neighbours_become_one_range() {
        assert_eq!(ranges(&[10124, 10123, 1000], &[0]), [(1000, 1000), (10123, 10124), (20123, 20124)]);
        assert_eq!(
            ranges(&[10123], &[0, 10]),
            [(10123, 10123), (20123, 20123), (1010123, 1010123), (1020123, 1020123)]
        );
        assert_eq!(ranges(&[], &[0]), []);
    }

    #[test]
    fn control_groups_are_found_wherever_they_are() {
        let mounts = "\
25 1 0:21 / /sys rw,nosuid - sysfs sysfs rw
33 25 0:28 / /sys/fs/cgroup rw,nosuid shared:9 - cgroup2 cgroup2 rw
40 24 0:32 / /dev/cpuset rw,relatime - cgroup none rw,cpuset
";
        assert_eq!(super::mounts(mounts, "cgroup").collect::<Vec<_>>(), ["/dev/cpuset"]);
        assert_eq!(super::mounts(mounts, "cgroup2").collect::<Vec<_>>(), ["/sys/fs/cgroup"]);
    }
}
