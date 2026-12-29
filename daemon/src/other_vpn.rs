//! VPNs of others, which the phone may have next to the proxy.
//!
//! Android leads apps into them by rules for ranges of users. That is the same for apps with a VPN of their
//! own and for WireGuard in the kernel, whose tool tells netd about its device. What a VPN itself sends to its
//! server must not go into it again, so it carries the mark [`PROTECTED`]. The sockets of an app do, and all
//! packets of WireGuard, which belong to nobody or to the app whose packet is inside.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::firewall::PROTECTED;
use crate::route::{NET_ID, Rule};
use crate::sys;

/// How the proxy gets along with them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Together {
    /// Apps use the VPN, and what it sends goes through the proxy. The app does not mention it, as it is the usual way.
    #[default]
    Through,
    /// Apps use the VPN, and what it sends goes straight out.
    Yield,
    /// Apps use the proxy. Only those that do without it get into the VPN.
    Before,
}

#[derive(Clone, Debug, PartialEq)]
pub struct OtherVpn {
    pub interface: String,
    /// Whether it is for apps in general, and not just for a few.
    pub is_wide: bool,
    /// Whether the kernel itself sends its packets.
    pub in_kernel: bool,
    /// The app that has it open, if there is one and it is known.
    pub owner: Option<u32>,
}

/// Android's own VPN also is one of the kernel, but its service does the talking.
const IPSEC: &str = "ipsec";

/// A few apps never are that many users.
const MANY: u32 = 1000;

/// Those that `rules` lead to.
pub fn find(rules: &[Rule]) -> Vec<OtherVpn> {
    let mut found: Vec<OtherVpn> = Vec::new();
    for (table, (first, last)) in rules.iter().filter_map(leads_users) {
        let Some(interface) = rules.iter().find_map(|rule| rule.interface_of(table)) else { continue };
        let is_wide = last - first >= MANY;
        if let Some(known) = found.iter_mut().find(|vpn| vpn.interface == interface) {
            known.is_wide |= is_wide;
            continue;
        }
        let has_program = Path::new("/sys/class/net").join(interface).join("tun_flags").exists();
        let in_kernel = !has_program && !interface.starts_with(IPSEC);
        found.push(OtherVpn { interface: interface.to_owned(), is_wide, in_kernel, owner: None });
    }
    found.sort_by(|a, b| a.interface.cmp(&b.interface));
    found
}

/// The routing table and the users, if this is what netd has for a VPN: a rule for everything that is not
/// protected from it. Since Android 12 apps may have a usual network of their own, which goes by its number.
fn leads_users(rule: &Rule) -> Option<(u32, (u32, u32))> {
    let is_vpn = rule.mark == 0 && rule.mask & PROTECTED != 0 && rule.mask & NET_ID == 0;
    rule.users
        .filter(|users| is_vpn && users.0 <= users.1 && rule.table > 255 && rule.output.is_empty())
        .map(|users| (rule.table, users))
}

/// An app has its device open before Android leads anyone there. If nobody is found for this long, it belongs to a
/// program that is no app.
const SEARCH: Duration = Duration::from_secs(20);

/// Which apps have the devices of VPNs open. All processes have to be looked at to find out, so it remembers that.
#[derive(Default)]
pub struct Openers(BTreeMap<String, Opener>);

struct Opener {
    /// The kernel's number for the device. The next one with the same name may belong to another app.
    index: Option<u32>,
    user: Option<u32>,
    since: Instant,
}

impl Openers {
    /// Adds the owners to `vpns`, which are all there are.
    pub fn tell(&mut self, vpns: &mut [OtherVpn]) {
        self.look(vpns, |name| sys::index_of(name).ok().flatten(), owner);
    }

    fn look(
        &mut self,
        vpns: &mut [OtherVpn],
        index: impl Fn(&str) -> Option<u32>,
        mut owner: impl FnMut(&str) -> Option<u32>,
    ) {
        self.0.retain(|name, _| vpns.iter().any(|vpn| vpn.interface == *name));
        for vpn in vpns.iter_mut().filter(|vpn| !vpn.in_kernel) {
            let index = index(&vpn.interface);
            let new = || Opener { index, user: None, since: Instant::now() };
            let opener = self.0.entry(vpn.interface.clone()).or_insert_with(new);
            if opener.index != index {
                *opener = new();
            }
            if opener.user.is_none() && opener.since.elapsed() < SEARCH {
                opener.user = owner(&vpn.interface);
            }
            vpn.owner = opener.user;
        }
    }
}

/// The app that has the device `interface` open.
fn owner(interface: &str) -> Option<u32> {
    /// The first user that is an app.
    const FIRST_APP: u32 = 10000;
    let processes = fs::read_dir("/proc").ok()?.flatten();
    processes.filter(|process| process.file_name().to_str().is_some_and(|name| name.parse::<u32>().is_ok())).find_map(
        |process| {
            let user = process.metadata().ok().map(|data| data.uid()).filter(|&user| user >= FIRST_APP)?;
            let files = fs::read_dir(process.path().join("fd")).ok()?.flatten();
            let mut devices = files.filter(|file| {
                fs::read_link(file.path()).is_ok_and(|path| path.ends_with("tun") && path.starts_with("/dev"))
            });
            devices
                .any(|file| {
                    let about = process.path().join("fdinfo").join(file.file_name());
                    let about = fs::read_to_string(about).unwrap_or_default();
                    about.lines().any(|line| line.strip_prefix("iff:").is_some_and(|name| name.trim() == interface))
                })
                .then_some(user)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_of_netd_tell_about_vpns() {
        let rule = |mark, mask, table, users, output: &str| Rule {
            mark,
            mask,
            table,
            users,
            output: output.into(),
            ..Rule::default()
        };
        let rules = [
            rule(0, 0, 1005, None, "rmnet0"),
            rule(0, 0, 1040, None, "tun9"),
            rule(0, 0x20000, 1040, Some((10123, 10123)), ""),
            rule(0, 0x30000, 1040, Some((0, 99999)), ""),
            // The usual network of an app, and what netd does not let through without a VPN.
            rule(0, 0xffff, 1005, Some((0, 99999)), ""),
            rule(0, 0x20000, 0, Some((0, 99999)), ""),
        ];
        let found = find(&rules);
        assert_eq!(found.len(), 1);
        assert!(found[0].interface == "tun9" && found[0].is_wide && found[0].in_kernel);
        assert!(!find(&rules[..3])[0].is_wide);
    }

    #[test]
    fn owners_are_not_looked_for_forever() {
        let mut openers = Openers::default();
        let vpn = |interface: &str, in_kernel| OtherVpn {
            interface: interface.into(),
            is_wide: true,
            in_kernel,
            owner: None,
        };
        let vpns = [vpn("ipsec0", false), vpn("tun0", false), vpn("wg0", true)];
        // Returns the owners, and for which devices it has looked.
        let look = |openers: &mut Openers, index: u32, user: Option<u32>, vpns: &[OtherVpn]| {
            let (mut vpns, mut looked) = (vpns.to_vec(), Vec::new());
            openers.look(
                &mut vpns,
                |_| Some(index),
                |name| {
                    looked.push(name.to_owned());
                    user.filter(|_| name == "tun0")
                },
            );
            (vpns.iter().map(|vpn| vpn.owner).collect::<Vec<_>>(), looked.join(" "))
        };
        assert_eq!(look(&mut openers, 5, None, &vpns), (vec![None; 3], "ipsec0 tun0".into()));
        assert_eq!(look(&mut openers, 5, Some(10123), &vpns), (vec![None, Some(10123), None], "ipsec0 tun0".into()));
        // One of them is known, and the other one has none.
        assert_eq!(look(&mut openers, 5, None, &vpns), (vec![None, Some(10123), None], "ipsec0".into()));
        for opener in openers.0.values_mut() {
            opener.since -= SEARCH;
        }
        assert_eq!(look(&mut openers, 5, None, &vpns), (vec![None, Some(10123), None], String::new()));
        // Another device by the same name, right away or after a while.
        assert_eq!(look(&mut openers, 6, Some(10200), &vpns), (vec![None, Some(10200), None], "ipsec0 tun0".into()));
        assert_eq!(look(&mut openers, 6, None, &[]), (vec![], String::new()));
        assert_eq!(look(&mut openers, 6, None, &vpns[1..2]), (vec![None], "tun0".into()));
    }
}
