//! What somebody needs to find out why something does not work on this phone: how things are at the
//! moment, and everything that was written down. The daemon need not run for this.

use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Result;

use crate::state;

/// For the shell. Not every version of Android has an answer to everything.
const QUESTIONS: [&str; 4] = [
    "date -u; uname -a; uptime; id; cat /proc/self/attr/current; echo; getenforce",
    r"getprop | grep -E '\[(ro\.product\.(brand|model|device)|ro\.build\.(fingerprint|display\.id|version\..*)|ro\.board\.platform|init\.svc\.netd|sys\.boot\.reason|persist\.device_config\..*(dns|connectivity|tether).*)\]'",
    "ip -s address; ip rule; ip -6 rule; ip route show table all; ip -6 route show table all",
    "ps -A -o USER,PID,PPID,S,RSS,ETIME,TIME,ARGS | grep -E '^USER|^root|^8642|x(es2)?ray|bpf2socks|hev'",
];

/// Only root gets answers to these.
const FOR_ROOT: [&str; 22] = [
    // Other modules may lead the same connections somewhere else.
    r#"su -v; for module in /data/adb/modules/*; do echo "$module $(cd "$module" && ls disable remove 2>/dev/null | tr '\n' ' ')$(grep -E '^(name|version)=' "$module/module.prop" | tr '\n' ' ')"; done"#,
    "iptables --version; iptables-save -c; ip6tables-save -c",
    "nft list ruleset 2>&1 | head -n 500",
    "ss -tuanpe | head -n 2000",
    "cat /proc/net/ip_tables_matches /proc/net/ip_tables_targets | sort -u | tr '\\n' ' '",
    "zcat /proc/config.gz | grep -E 'TPROXY|CONNMARK|_XT_|BPF|CGROUP|INET_.*DIAG|TCP_CONG|MULTIPLE_TABLES|NF_|JUMP_LABEL|_TUN='",
    "grep -H . /proc/sys/net/core/bpf_jit_enable /proc/sys/net/ipv[46]/*fwmark* /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv4/tcp_*congestion* /proc/sys/net/ipv4/tcp_fastopen /proc/sys/net/ipv4/conf/*/rp_filter",
    "grep -E 'cgroup|bpf' /proc/mounts; ls -laZ /data/adb/xes2ray /sys/fs/bpf",
    "settings list global | grep -E '^(private_dns|captive_portal|airplane|tether|mobile_data|wifi_on|network_|low_power|cached_apps_freezer)'",
    "dumpsys -t 8 connectivity",
    "dumpsys -t 8 network_stack",
    "dumpsys -t 8 dnsresolver",
    "dumpsys -t 8 vpn_management",
    "dumpsys -t 8 tethering",
    "dumpsys -t 8 netpolicy | head -n 200",
    "dumpsys -t 8 deviceidle | head -n 100",
    "dumpsys -t 8 activity services io.github.gnadgnaoh.xes2ray",
    "dumpsys -t 8 activity exit-info io.github.gnadgnaoh.xes2ray",
    "dumpsys -t 8 package io.github.gnadgnaoh.xes2ray | head -n 150",
    "cmd appops get io.github.gnadgnaoh.xes2ray",
    "dmesg | tail -n 1500",
    "cat /data/system/packages.list | cut -d ' ' -f 1,2",
];

/// What Android and its apps have written lately.
const LATEST: &str = "logcat -d -v threadtime -v UTC -t 4000";

/// The same since the phone has started, or since there is no more room for it.
const LOGCAT: &str = "logcat -d -v threadtime -v UTC -b main,system,crash,events";

/// What matters in there.
const TOPICS: [&str; 22] = [
    "xes2ray",
    "xray",
    "netd",
    "resolv",
    "dns",
    "networkmonitor",
    "networkstack",
    "connectivity",
    "vpn",
    "tether",
    "iptables",
    "bpf",
    "magisk",
    "kernelsu",
    "apatch",
    "am_kill",
    "am_proc",
    "androidruntime",
    "fatal",
    "dctracker",
    "datanetwork",
    "ipclient",
];
const MOST: usize = 12_000;

const PATIENCE: Duration = Duration::from_secs(15);

/// Prints all answers, and the log from the `places` where a daemon has worked.
pub fn write(places: impl Iterator<Item = String>) -> Result<()> {
    let is_root = unsafe { libc::geteuid() } == 0;
    let (more, home) = if is_root { (&FOR_ROOT[..], Some(state::DIRECTORY.to_owned())) } else { (&[][..], None) };
    for question in QUESTIONS.iter().chain(more) {
        ask(question)?;
    }
    ask_for_topics()?;
    ask(LATEST)?;
    for place in home.into_iter().chain(places) {
        ask(&format!("cd '{place}' && ls -l && cat log.old.txt log.txt"))?;
        ask(&format!("cd '{place}' && cat core.old.txt core.txt"))?;
    }
    Ok(())
}

/// All programs of a question are in one group, which can be stopped as a whole.
fn shell(question: &str) -> Command {
    let mut shell = Command::new("sh");
    shell.args(["-c", &format!("({question}) 2>&1")]).stdin(Stdio::null()).process_group(0);
    shell
}

/// The `grep` of some phones takes too long for the whole log.
fn ask_for_topics() -> Result<()> {
    let mut output = io::stdout();
    writeln!(output, "\n===== {LOGCAT}, only lines about {}", TOPICS.join(", "))?;
    let mut shell = shell(LOGCAT).stdout(Stdio::piped()).spawn()?;
    let group = shell.id() as i32;
    let (done, end) = mpsc::channel::<()>();
    let watch = thread::spawn(move || {
        if end.recv_timeout(PATIENCE) == Err(RecvTimeoutError::Timeout) {
            unsafe { libc::kill(-group, libc::SIGKILL) };
        }
    });
    let mut found = VecDeque::new();
    for line in BufReader::new(shell.stdout.take().unwrap()).split(b'\n') {
        let line = line?;
        let text = String::from_utf8_lossy(&line).to_ascii_lowercase();
        if TOPICS.iter().any(|topic| text.contains(topic)) {
            found.push_back(line);
            if found.len() > MOST {
                found.pop_front();
            }
        }
    }
    drop(done);
    watch.join().unwrap();
    shell.wait()?;
    for line in found {
        output.write_all(&line)?;
        output.write_all(b"\n")?;
    }
    Ok(())
}

fn ask(question: &str) -> Result<()> {
    let mut output = io::stdout();
    writeln!(output, "\n===== {question}")?;
    output.flush()?;
    let started = Instant::now();
    let mut shell = shell(question).spawn()?;
    while shell.try_wait()?.is_none() {
        if started.elapsed() > PATIENCE {
            unsafe { libc::kill(-(shell.id() as i32), libc::SIGKILL) };
            writeln!(output, "===== This took too long.")?;
            shell.wait()?;
        }
        thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}
