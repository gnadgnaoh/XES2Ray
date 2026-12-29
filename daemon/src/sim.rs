//! Which carrier a mobile network belongs to, for users who want another server with another SIM card. The kernel does
//! not know that, but Android tells root.

use std::collections::HashMap;
use std::process::Command;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use log::{info, warn};

use crate::android::{property, setting};
use crate::network::{Kind, Network};
use crate::sys;

/// What Android calls the carriers of the SIM cards, in the order of the slots: `45202,45204`.
const CARRIERS: &str = "gsm.sim.operator.numeric";

/// Android is slow while it starts or moves to another network.
const PATIENCE: Duration = Duration::from_secs(5);

/// But nothing else can wait that long. After this the answer is looked for from time to time.
const MOMENT: Duration = Duration::from_secs(1);
const NEXT_LOOK: Duration = Duration::from_millis(300);

/// Nobody can tell yet when Android has just started, so it is asked again after longer and longer breaks.
const FIRST_BREAK: Duration = Duration::from_secs(2);
const LONGEST_BREAK: Duration = Duration::from_secs(60);

/// Carriers by the number that Android has for a SIM card. A card keeps it for good.
type Cards = HashMap<u32, String>;

/// Android's number for a network, and its interface.
type Which = (Option<u32>, Option<String>);

/// The carrier, or none if this is no mobile network after all. That only happens if nobody is sure.
type Answer = Result<Option<String>>;

/// How to find the carrier of the network with this number, if it has one. The flag tells whether it surely is mobile.
type Find = fn(Option<u32>, bool, &mut Cards) -> Answer;

pub struct Sims {
    find: Find,
    known: Cards,
    /// The network that all of this is about.
    which: Which,
    /// What Android has said about it.
    answer: Option<Option<String>>,
    /// Who waits for Android.
    question: Option<Receiver<(Answer, Cards)>>,
    failures: u32,
    /// When to look again.
    due: Option<Instant>,
}

impl Default for Sims {
    fn default() -> Self {
        Self::by(find)
    }
}

impl Sims {
    fn by(find: Find) -> Self {
        let known = Cards::new();
        Self { find, known, which: Which::default(), answer: None, question: None, failures: 0, due: None }
    }

    /// Adds the code of the country and of the carrier who has sold the SIM card for `network`, if it is a mobile one.
    /// If nobody can tell yet, it says that, and it takes another look when it is [`due`](Self::due).
    pub fn tell(&mut self, network: &mut Network) {
        (network.carrier, network.unsure) = (None, false);
        // Some modems look just like a cable.
        let is_sure = match network.kind {
            Some(Kind::Mobile) => true,
            Some(Kind::Wired) => false,
            _ => return self.rest(),
        };
        let which = (network.id, network.interface.clone());
        // Without a number it may be another one each time.
        if self.which != which || self.answer.is_some() && network.id.is_none() {
            self.rest();
            self.which = which;
        }
        if self.answer.is_none() {
            self.ask(network.id, is_sure);
        }
        match &self.answer {
            Some(carrier) => network.carrier.clone_from(carrier),
            None => network.unsure = true,
        }
    }

    /// When there may be an answer.
    pub fn due(&self) -> Option<Instant> {
        self.due
    }

    /// The next look need not be at once if this one has come to nothing.
    pub fn postpone(&mut self) {
        if let Some(due) = &mut self.due {
            *due = (*due).max(Instant::now() + NEXT_LOOK);
        }
    }

    /// Nobody wants to know any more.
    pub fn rest(&mut self) {
        *self = Self { known: std::mem::take(&mut self.known), ..Self::by(self.find) };
    }

    fn ask(&mut self, id: Option<u32>, is_sure: bool) {
        let (question, moment) = match self.question.take() {
            Some(question) => (question, Duration::ZERO),
            None if self.due.is_some_and(|due| due > Instant::now()) => return,
            None => {
                let (sender, question) = mpsc::channel();
                let (find, mut known) = (self.find, self.known.clone());
                thread::spawn(move || {
                    let answer = find(id, is_sure, &mut known);
                    // The phone may be somewhere else by now.
                    let _ = sender.send((answer, known));
                });
                (question, MOMENT)
            }
        };
        match question.recv_timeout(moment) {
            Ok((answer, known)) => {
                self.known = known;
                match answer {
                    Ok(carrier) => {
                        info!("the network {id:?} belongs to the carrier {carrier:?}");
                        (self.answer, self.failures, self.due) = (Some(carrier), 0, None);
                    }
                    Err(e) => self.fail(&format!("{e:#}")),
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                if !moment.is_zero() {
                    warn!("Android takes long to tell whose mobile network this is");
                }
                self.question = Some(question);
                self.due = Some(Instant::now() + NEXT_LOOK);
            }
            Err(RecvTimeoutError::Disconnected) => self.fail("the question got lost"),
        }
    }

    fn fail(&mut self, why: &str) {
        let pause = FIRST_BREAK.saturating_mul(2u32.saturating_pow(self.failures)).min(LONGEST_BREAK);
        self.failures += 1;
        warn!("nobody can tell whose mobile network this is, so Android is asked again in {pause:?}: {why}");
        self.due = Some(Instant::now() + pause);
    }
}

fn find(network: Option<u32>, is_sure: bool, known: &mut Cards) -> Answer {
    let slots = property(CARRIERS)?;
    // Without its SIM card there would be no network.
    if let Some(carrier) = only(&slots).filter(|_| is_sure) {
        return Ok(Some(carrier.to_owned()));
    }
    let agent = match network {
        Some(id) => agent(id),
        None => Err(anyhow!("it has no number")),
    };
    let card = match agent {
        Ok(agent) => card_of(&agent),
        Err(_) if is_sure => None,
        Err(e) => return Err(e),
    };
    let card = match card {
        Some(card) => card,
        None if is_sure => usual_card()?,
        None => return Ok(None),
    };
    if !known.contains_key(&card) {
        known.extend(cards(&rows()?, &slots));
    }
    let carrier = known.get(&card).with_context(|| format!("SIM card {card} is not in {slots:?}"))?;
    Ok(Some(carrier.clone()))
}

/// The carrier, if all SIM cards are from the same one.
fn only(slots: &str) -> Option<&str> {
    let mut carriers = slots.split(',').map(str::trim).filter(|carrier| !carrier.is_empty());
    let first = carriers.next()?;
    carriers.all(|carrier| carrier == first).then_some(first)
}

/// What Android has to say about the network with this number. All of its networks together are too much.
fn agent(network: u32) -> Result<String> {
    let question = format!("dumpsys -t 4 connectivity | grep -F 'network{{{network}}}'");
    let output = sys::run(Command::new("sh").args(["-c", &question]), &[], PATIENCE)?;
    let text = String::from_utf8_lossy(&output.stdout);
    let agent = text.lines().find(|line| line.trim_start().starts_with("NetworkAgentInfo"));
    agent.map(str::to_owned).with_context(|| format!("Android does not know the network {network}"))
}

/// The number of the SIM card that a network is for: `Specifier: <TelephonyNetworkSpecifier [mSubId = 2]>`, or only
/// `Specifier: <2>` in old versions of Android.
fn card_of(agent: &str) -> Option<u32> {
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
                "  NetworkAgentInfo{{network{{100}}  handle{{432902426637}}  \
                 ni{{MOBILE[LTE] CONNECTED extra: v-internet}} nc{{[ Transports: CELLULAR Specifier: <{specifier}> \
                 SubscriptionIds: {{2}}]}}}}"
            )
        };
        assert_eq!(card_of(&agent("TelephonyNetworkSpecifier [mSubId = 2]")), Some(2));
        assert_eq!(card_of(&agent("12")), Some(12));
        assert_eq!(card_of(&agent("android.net.Something")), None);
        assert_eq!(card_of("  NetworkAgentInfo{network{100}  nc{[ Transports: ETHERNET ]}}"), None);
    }

    fn mobile(id: Option<u32>) -> Network {
        Network { kind: Some(Kind::Mobile), interface: Some("rmnet0".into()), id, ..Network::default() }
    }

    /// What `sims` tell about `network`, and whether nobody can tell yet.
    fn ask(sims: &mut Sims, mut network: Network) -> (Option<String>, bool) {
        sims.tell(&mut network);
        (network.carrier, network.unsure)
    }

    #[test]
    fn an_answer_holds_as_long_as_the_network() {
        let mut sims = Sims::by(|id, is_sure, known| {
            known.insert(known.len() as u32, String::new());
            Ok(is_sure.then(|| format!("{id:?} {}", known.len())))
        });
        assert_eq!(ask(&mut sims, mobile(Some(7))), (Some("Some(7) 1".into()), false));
        assert_eq!(ask(&mut sims, mobile(Some(7))), (Some("Some(7) 1".into()), false));
        assert_eq!(ask(&mut sims, mobile(Some(8))), (Some("Some(8) 2".into()), false));
        assert_eq!(ask(&mut sims, mobile(None)), (Some("None 3".into()), false));
        assert_eq!(ask(&mut sims, mobile(None)), (Some("None 4".into()), false));
        // Neither of these is mobile, and the first one is only known to be so by now.
        let cable = Network { kind: Some(Kind::Wired), ..mobile(Some(9)) };
        assert_eq!(ask(&mut sims, cable.clone()), (None, false));
        assert_eq!((ask(&mut sims, cable), sims.known.len()), ((None, false), 5));
        assert_eq!(ask(&mut sims, Network { kind: Some(Kind::Wifi), ..mobile(Some(9)) }), (None, false));
        assert_eq!((sims.due(), sims.known.len()), (None, 5));
    }

    #[test]
    fn android_is_asked_again_if_it_cannot_tell() {
        let mut sims = Sims::by(|_, _, known| {
            let is_ready = known.insert(1, String::new()).is_some();
            if is_ready { Ok(Some("45204".into())) } else { Err(anyhow!("not yet")) }
        });
        assert_eq!(ask(&mut sims, mobile(Some(7))), (None, true));
        // Until then nobody asks, however often the network changes.
        assert_eq!(ask(&mut sims, mobile(Some(7))), (None, true));
        let pause = sims.due().unwrap() - Instant::now();
        assert!(pause > FIRST_BREAK / 2 && pause <= FIRST_BREAK, "{pause:?}");
        sims.due = Some(Instant::now());
        assert_eq!(ask(&mut sims, mobile(Some(7))), (Some("45204".into()), false));
        assert_eq!(sims.due(), None);
        for _ in 0..40 {
            sims.fail("no");
        }
        assert!(sims.due().unwrap() - Instant::now() <= LONGEST_BREAK);
        // Another network is another question.
        assert_eq!(ask(&mut sims, mobile(Some(8))), (Some("45204".into()), false));
        // And so is one that nobody wants to know about any more.
        sims.fail("no");
        assert_eq!(ask(&mut sims, Network::default()), (None, false));
        assert_eq!(sims.due(), None);
    }

    #[test]
    fn nobody_waits_long_for_android() {
        let mut sims = Sims::by(|_, _, _| {
            thread::sleep(MOMENT * 2);
            Ok(Some("45204".into()))
        });
        let start = Instant::now();
        assert_eq!(ask(&mut sims, mobile(Some(7))), (None, true));
        assert!(start.elapsed() < MOMENT * 3 / 2, "{:?}", start.elapsed());
        // Another look takes no time, and does not ask twice.
        assert_eq!(ask(&mut sims, mobile(Some(7))), (None, true));
        assert!(start.elapsed() < MOMENT * 3 / 2 && sims.due().unwrap() <= Instant::now() + NEXT_LOOK);
        while ask(&mut sims, mobile(Some(7))) != (Some("45204".into()), false) {
            assert!(start.elapsed() < MOMENT * 3, "{:?}", start.elapsed());
            thread::sleep(NEXT_LOOK / 3);
        }
    }

    #[test]
    fn cards_are_where_android_says() {
        let rows = "Row: 0 _id=1, sim_id=1\nRow: 1 _id=2, sim_id=0\nRow: 2 _id=3, sim_id=-1\nRow: 3 _id=4, sim_id=2\n";
        assert_eq!(cards(rows, "45202,45204"), [(1, "45204".into()), (2, "45202".into())]);
        assert_eq!(cards(rows, "45202,"), [(2, "45202".into())]);
        assert!(cards("No result found.", "45202,45204").is_empty());
    }
}
