//! Which carrier a mobile network belongs to, for users who want another server with another SIM card. The kernel does
//! not know that, but Android tells root.

use std::collections::HashMap;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result};
use log::{info, warn};

use crate::android::{property, setting};
use crate::network::{Kind, Network};
use crate::sys;

/// What Android calls the carriers of the SIM cards, in the order of the slots: `45202,45204`.
const CARRIERS: &str = "gsm.sim.operator.numeric";

/// Android is slow while it starts or moves to another network.
const PATIENCE: Duration = Duration::from_secs(5);

#[derive(Default)]
pub struct Sims {
    /// Android's number for the network that was looked at last, and its carrier.
    last: Option<(u32, String)>,
    /// Carriers by the number that Android has for a SIM card. A card keeps it for good.
    known: HashMap<u32, String>,
}

impl Sims {
    /// The code of the country and of the carrier who has sold the SIM card for `network`. None if it is not a mobile
    /// one, or if nobody can tell.
    pub fn carrier(&mut self, network: &Network) -> Option<String> {
        // Some modems look just like a cable.
        let is_sure = match network.kind {
            Some(Kind::Mobile) => true,
            Some(Kind::Wired) => false,
            _ => return None,
        };
        if let Some((_, carrier)) = self.last.as_ref().filter(|last| Some(last.0) == network.id) {
            return Some(carrier.clone());
        }
        match self.find(network.id, is_sure) {
            Ok(carrier) => {
                info!("the network {:?} belongs to the carrier {carrier:?}", network.id);
                self.last = network.id.zip(carrier.clone());
                carrier
            }
            Err(e) => {
                warn!("nobody can tell whose mobile network this is: {e:#}");
                None
            }
        }
    }

    /// None if this is no mobile network after all, which only happens if nobody `is_sure`.
    fn find(&mut self, network: Option<u32>, is_sure: bool) -> Result<Option<String>> {
        let slots = property(CARRIERS)?;
        // Without its SIM card there would be no network.
        if let Some(carrier) = only(&slots).filter(|_| is_sure) {
            return Ok(Some(carrier.to_owned()));
        }
        let card = match network.and_then(|id| card_of(&agents(id)?)) {
            Some(card) => card,
            None if is_sure => usual_card()?,
            None => return Ok(None),
        };
        if !self.known.contains_key(&card) {
            self.known.extend(cards(&rows()?, &slots));
        }
        let carrier = self.known.get(&card).with_context(|| format!("SIM card {card} is not in {slots:?}"))?;
        Ok(Some(carrier.clone()))
    }
}

/// The carrier, if all SIM cards are from the same one.
fn only(slots: &str) -> Option<&str> {
    let mut carriers = slots.split(',').map(str::trim).filter(|carrier| !carrier.is_empty());
    let first = carriers.next()?;
    carriers.all(|carrier| carrier == first).then_some(first)
}

/// What Android has to say about the network with this number. All of it together is too much.
fn agents(network: u32) -> Option<String> {
    let question = format!("dumpsys -t 4 connectivity | grep -F 'network{{{network}}}'");
    let output = sys::run(Command::new("sh").args(["-c", &question]), &[], PATIENCE).ok()?;
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The number of the SIM card that a network is for: `Specifier: <TelephonyNetworkSpecifier [mSubId = 2]>`, or only
/// `Specifier: <2>` in old versions of Android.
fn card_of(agents: &str) -> Option<u32> {
    let agent = agents.lines().find(|line| line.trim_start().starts_with("NetworkAgentInfo"))?;
    let specifier = agent.split_once("Specifier: <")?.1.split_once('>')?.0;
    let number = specifier.rsplit(|c: char| !c.is_ascii_digit()).find(|number| !number.is_empty())?;
    number.parse().ok()
}

/// The one that the user has chosen for mobile data.
fn usual_card() -> Result<u32> {
    setting("multi_sim_data_call")?.parse().context("no SIM card is chosen for mobile data")
}

/// Every SIM card that has ever been in the phone, and where it is: `Row: 0 _id=1, sim_id=0`.
fn rows() -> Result<String> {
    let mut command = Command::new("content");
    command.args(["query", "--uri", "content://telephony/siminfo", "--projection", "_id:sim_id"]);
    let output = sys::run(&mut command, &[], PATIENCE)?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The carriers of the SIM cards in `rows` that are in one of the `slots`.
fn cards(rows: &str, slots: &str) -> Vec<(u32, String)> {
    let slots: Vec<_> = slots.split(',').map(str::trim).collect();
    let card = |row: &str| {
        let value = |name| row.split([' ', ',']).find_map(|field| field.strip_prefix(name));
        let slot: usize = value("sim_id=")?.parse().ok()?;
        let carrier = slots.get(slot).filter(|carrier| !carrier.is_empty())?;
        Some((value("_id=")?.parse().ok()?, (*carrier).to_owned()))
    };
    rows.lines().filter_map(card).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_carrier_needs_no_questions() {
        assert_eq!(only("45204"), Some("45204"));
        assert_eq!(only(",45204"), Some("45204"));
        assert_eq!(only("45204,45204"), Some("45204"));
        assert_eq!(only("45202,45204"), None);
        assert_eq!(only(","), None);
        assert_eq!(only(""), None);
    }

    #[test]
    fn a_network_tells_its_sim_card() {
        let agent = |specifier| {
            format!(
                "Active default network: 100\n  NetworkAgentInfo{{network{{100}}  handle{{432902426637}}  \
                 ni{{MOBILE[LTE] CONNECTED extra: v-internet}} nc{{[ Transports: CELLULAR Specifier: <{specifier}> \
                 SubscriptionIds: {{2}}]}}}}"
            )
        };
        assert_eq!(card_of(&agent("TelephonyNetworkSpecifier [mSubId = 2]")), Some(2));
        assert_eq!(card_of(&agent("12")), Some(12));
        assert_eq!(card_of(&agent("android.net.Something")), None);
        assert_eq!(card_of("    NetworkRequest [ REQUEST id=5, [ Specifier: <2>] ] network{100}"), None);
    }

    #[test]
    fn cards_are_where_android_says() {
        let rows = "Row: 0 _id=1, sim_id=1\nRow: 1 _id=2, sim_id=0\nRow: 2 _id=3, sim_id=-1\nRow: 3 _id=4, sim_id=2\n";
        assert_eq!(cards(rows, "45202,45204"), [(1, "45204".into()), (2, "45202".into())]);
        assert_eq!(cards(rows, "45202,"), [(2, "45202".into())]);
        assert!(cards("No result found.", "45202,45204").is_empty());
    }
}
