//! Servers that stand in for each other. When the one in use does not work any more, the next one that does takes
//! its place, until a better one is back. Nobody is asked whether he works as long as there are answers.

use std::collections::VecDeque;
use std::mem;
use std::rc::Rc;

use anyhow::{Context, Result, bail, ensure};

use crate::config::{self, Server, Site};
use crate::core::{Core, FLOW, GROUP};
use crate::flow::{Flow, Near, TCP};
use crate::rescue::stumble;
use crate::route::Target;
use crate::slab::Token;
use crate::{note, sys};

/// How long a flow has no answer until we ask the server itself, in milliseconds like everything here.
const SILENCE: u64 = 3_000;
/// The server in use has so much time for that until others are asked as well, and each of them until the next one.
/// It gets this once more after one of them has answered.
const HEAD_START: u64 = 1_000;
/// How long anyone has at all.
const PATIENCE: u64 = 10_000;
/// How long a server is above suspicion after it was asked and has answered: the first time, and at most. This does
/// not count if there is no connection to it.
const TRUST: (u64, u64) = (10_000, 60_000);
/// There is never less between two searches.
const CALM: u64 = 2_000;
/// The first and the longest rest after nobody has answered. Then there is probably no network at all.
const REST: (u64, u64) = (4_000, 30_000);
/// The same until someone looks whether a better server is back, unless the config says something else.
const RETURN: (u64, u64) = (120_000, 3_600_000);
/// If a server fails so soon after its return, it has to wait longer next time.
const RELAPSE: u64 = 600_000;

/// What everyone fetches to see whether there is a way out. The answer is as small as possible.
pub const USUAL: &str = "http://www.gstatic.com/generate_204";

/// How to find out whether a server works: what it has to fetch, and from where.
#[derive(Clone)]
pub struct Watch {
    pub place: Target,
    pub question: String,
    /// The first and the longest rest until someone looks whether a better server is back.
    pub back: (u64, u64),
}

impl Watch {
    pub fn new(url: &str, back: Option<u64>) -> Result<Self> {
        let rest = url.strip_prefix("http://").with_context(|| format!("{url} does not begin with http://"))?;
        let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let path = if path.is_empty() { "/" } else { path };
        ensure!(rest.bytes().all(|letter| letter.is_ascii_graphic()), "{url} has letters that must be escaped");
        // Such addresses look the same as those of DNS servers.
        let place = match config::dns_place(host, 80)?.0 {
            Site::Address(address) => Target::at(address.ip(), address.port()),
            Site::Name(name, port) => Target::named(&name, port),
            Site::Nowhere => bail!("{url} is nowhere"),
        };
        let question = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        Ok(Self { place, question, back: back.map_or(RETURN, |back| (back.max(1), RETURN.1.max(back))) })
    }
}

/// Times are those of `Core::now`, which stands still while the phone sleeps, or of a clock that does not.
pub struct Group {
    /// The best one comes first.
    pub members: Vec<Rc<Server>>,
    /// The one in use.
    pub used: usize,
    failed: Vec<u32>,
    rtt_ms: Vec<u64>,
    rest: (u64, u64),
    search: Option<Search>,
    /// When the next timer is due, or 0.
    wake: u64,
    /// The last thing without an answer has begun then. Perhaps there was not even a connection.
    doubt: Option<(u64, bool)>,
    /// By the clock: there is no search before that, and none without a good reason before the other.
    calm: u64,
    trusted: u64,
    /// How many searches have found nobody, and how many have shown that the one in use works.
    vain: u32,
    proofs: u32,
    /// By the clock: when to see whether a better one is back, and when it was. How often it was not.
    back: u64,
    returned: u64,
    backs: u32,
}

struct Search {
    since: u64,
    /// The one in use works, but there may be a better one.
    is_return: bool,
    left: VecDeque<usize>,
    /// When the next one is asked.
    next: u64,
    /// Who was asked, and when.
    asked: Vec<(usize, u64, Token)>,
    /// Who has answered, and until when the one in use can still do that.
    found: Option<(usize, u64)>,
    /// The one in use does not work, or it did not before there was a network.
    is_broken: bool,
    /// It was asked again.
    is_sure: bool,
}

/// What has to happen now.
#[derive(Debug, PartialEq)]
pub enum Step {
    /// Find out whether this one works, and tell [`Group::asks`].
    Ask(usize),
    /// From now on another one is in use instead of `before`, which works if the new one is better.
    Use { before: usize, is_better: bool },
    /// Look again at this time.
    Wait(u64),
    /// Nothing until a flow begins.
    Rest,
}

impl Group {
    /// If it does not begin with the best one, that one has failed a moment before `clock`.
    pub fn new(members: Vec<Rc<Server>>, used: usize, rest: (u64, u64), clock: u64) -> Self {
        let count = members.len();
        Self {
            members,
            used,
            failed: vec![0; count],
            rtt_ms: vec![0; count],
            rest,
            search: None,
            wake: 0,
            doubt: None,
            calm: 0,
            trusted: 0,
            vain: 0,
            proofs: 0,
            back: clock + rest.0,
            returned: 0,
            backs: 0,
        }
    }

    pub fn is_used(&self, server: &Server) -> bool {
        let used = &*self.members[self.used];
        std::ptr::eq(used, server) || used.down.as_deref().is_some_and(|down| std::ptr::eq(down, server))
    }

    /// Something that has begun at `since` got no answer from a server, or not even a connection. Returns whether that
    /// is news.
    fn doubt(&mut self, server: &Server, since: u64, is_far: bool) -> bool {
        if !self.is_used(server) || since < self.members[self.used].good.get() {
            return false;
        }
        let before = self.doubt.replace((since, is_far));
        before.is_none_or(|before| is_far && !before.1)
    }

    /// The flow `token` finds out about a member.
    fn asks(&mut self, member: usize, token: Token, now: u64) {
        if let Some(search) = &mut self.search {
            search.asked.push((member, now, token));
        }
    }

    /// Someone who was asked has answered, or it has turned out that he does not.
    fn hear(&mut self, token: Token, works: bool, now: u64) {
        let Some(search) = &mut self.search else { return };
        let Some(at) = search.asked.iter().position(|asked| asked.2 == token) else { return };
        let (member, since, _) = search.asked.swap_remove(at);
        if works {
            self.failed[member] = 0;
            let rtt = now.saturating_sub(since).max(1);
            self.rtt_ms[member] = if self.rtt_ms[member] == 0 { rtt } else { (self.rtt_ms[member] * 3 + rtt) / 4 };
        } else {
            self.failed[member] = self.failed[member].saturating_add(1);
        }
        search.note(member, self.used, works.then(|| now - since), now);
    }

    /// Nobody could even be asked.
    fn fails(&mut self, member: usize, now: u64) {
        self.failed[member] = self.failed[member].saturating_add(1);
        if let Some(search) = &mut self.search {
            search.note(member, self.used, None, now);
        }
    }

    /// Those who were asked and have not answered in time.
    fn too_late(&mut self, now: u64) -> Vec<Token> {
        let Some(search) = &mut self.search else { return Vec::new() };
        let late: Vec<_> = search.asked.extract_if(.., |asked| now >= asked.1 + PATIENCE).collect();
        for (member, ..) in &late {
            self.failed[*member] = self.failed[*member].saturating_add(1);
            search.note(*member, self.used, None, now);
        }
        late.into_iter().map(|asked| asked.2).collect()
    }

    /// Resets failure and backoff state after a network change. Returns the delay (ms) before probing a better server.
    pub fn reset_network(&mut self, clock: u64) -> Option<u64> {
        self.backs = 0;
        self.vain = 0;
        self.calm = 0;
        self.trusted = 0;
        let delay = self.rest.0.min(3_000);
        self.back = clock + delay;
        self.failed.fill(0);
        self.rtt_ms.fill(0);
        (self.used != 0 && self.search.is_none()).then_some(delay)
    }

    fn end_search(&mut self) -> Vec<Token> {
        let asked = self.search.take().map(|search| search.asked).unwrap_or_default();
        asked.into_iter().map(|asked| asked.2).collect()
    }

    /// What to do now. `waiting` is when the first flow has begun that has no answer, among those since the last
    /// answer of the server in use. Whoever is in `over` need not be asked any more.
    fn step(&mut self, now: u64, asleep: u64, waiting: Option<u64>, over: &mut Vec<Token>) -> Step {
        let clock = now + asleep;
        let good = self.members[self.used].good.get();
        // When there is a search because of what does not work.
        self.doubt = self.doubt.filter(|(since, _)| *since >= good);
        let patient = self.calm.max(self.trusted).saturating_sub(asleep);
        let due = match (self.doubt, waiting) {
            (Some((_, true)), _) => Some(self.calm.saturating_sub(asleep)),
            (Some(_), _) => Some(patient),
            (None, Some(since)) => Some(patient.max(since + SILENCE)),
            _ => None,
        };
        let is_due = due.is_some_and(|due| due <= now);
        if is_due && self.search.as_ref().is_some_and(|search| search.is_return) {
            over.append(&mut self.end_search());
        }
        if self.search.is_none() {
            let left = match due {
                _ if is_due => {
                    let mut others: Vec<usize> = (0..self.members.len()).filter(|at| *at != self.used).collect();
                    others.sort_by_key(|&at| (self.failed[at] > 0, self.failed[at], latency_rank(self.rtt_ms[at]), at));
                    others.into()
                }
                _ if self.used != 0 && clock >= self.back => (0..self.used).collect(),
                Some(due) => return Step::Wait(due),
                None => return Step::Rest,
            };
            self.doubt = None;
            self.search = Some(Search {
                since: now,
                is_return: !is_due,
                left,
                next: if is_due { now + HEAD_START } else { now },
                asked: Vec::new(),
                found: None,
                is_broken: false,
                is_sure: false,
            });
            if is_due {
                return Step::Ask(self.used);
            }
        }
        let Some(search) = &mut self.search else { return Step::Rest };

        if good > search.since && !search.is_return {
            // It was something else.
            self.trusted = clock + growing(TRUST, self.proofs);
            (self.calm, self.vain, self.proofs, self.doubt) = (clock + CALM, 0, self.proofs + 1, None);
            over.append(&mut self.end_search());
            return self.step(now, asleep, waiting, over);
        }
        if let Some((found, limit)) = search.found {
            if !search.is_return && search.is_broken && !search.is_sure {
                // Perhaps there was no network when it was asked. Now there is one.
                (search.is_broken, search.is_sure) = (false, true);
                return Step::Ask(self.used);
            }
            if !(search.is_return || search.is_broken || now >= limit) {
                return Step::Wait(limit);
            }
            let (before, is_better) = (mem::replace(&mut self.used, found), search.is_return);
            if is_better {
                self.returned = clock;
            } else {
                let is_relapse = self.returned != 0 && clock < self.returned + RELAPSE;
                self.backs = if is_relapse { self.backs + 1 } else { 0 };
            }
            (self.back, self.calm, self.trusted) = (clock + growing(self.rest, self.backs), clock + CALM, 0);
            (self.vain, self.proofs, self.doubt) = (0, 0, None);
            over.append(&mut self.end_search());
            return Step::Use { before, is_better };
        }
        if now >= search.next
            && let Some(member) = search.left.pop_front()
        {
            search.next = now + HEAD_START;
            return Step::Ask(member);
        }
        if search.asked.is_empty() && search.left.is_empty() {
            if search.is_return {
                self.backs += 1;
                self.back = clock + growing(self.rest, self.backs);
            } else {
                self.calm = clock + growing(REST, self.vain);
                self.vain += 1;
            }
            (self.search, self.doubt) = (None, None);
            return self.step(now, asleep, waiting, over);
        }
        let next = (!search.left.is_empty()).then_some(search.next);
        let limit = search.asked.iter().map(|asked| asked.1 + PATIENCE).min();
        // Whoever looks for a better one must not miss that the one in use fails.
        let due = due.filter(|_| search.is_return);
        Step::Wait([next, limit, due].into_iter().flatten().min().unwrap_or(now + HEAD_START))
    }
}

impl Search {
    /// Somebody has answered after a `time`, or he does not work.
    fn note(&mut self, member: usize, used: usize, time: Option<u64>, now: u64) {
        match time {
            Some(time) if member != used => {
                let (best, limit) = self.found.unwrap_or((member, now + time.max(HEAD_START)));
                self.found = Some((best.min(member), limit));
            }
            Some(_) => {}
            // There is no reason to wait for the next one.
            None => {
                self.is_broken |= member == used;
                self.next = 0;
            }
        }
    }
}

/// Orders healthy backups: proven fast (<250 ms) first, unmeasured next, slow backups by 250 ms bands.
fn latency_rank(rtt_ms: u64) -> u64 {
    if rtt_ms == 0 {
        1
    } else if rtt_ms < 250 {
        0
    } else {
        1 + rtt_ms / 250
    }
}

/// It doubles every time.
fn growing((first, most): (u64, u64), times: u32) -> u64 {
    first.saturating_mul(1 << times.min(20)).min(most)
}

impl Core {
    /// Says which servers may be in use, the best one first, and with which of them it goes on.
    pub fn stand_in(&mut self, members: Vec<Rc<Server>>, used: usize) {
        let asked = self.group.as_mut().map(|group| group.end_search()).unwrap_or_default();
        self.chosen = members.get(used).cloned();
        let clock = self.now + sys::asleep();
        self.group = (members.len() > 1).then(|| Box::new(Group::new(members, used, self.watch.back, clock)));
        self.stop_asking(asked);
    }

    /// A server is gone for good.
    pub fn never_stand_in(&mut self, server: &Rc<Server>) {
        let Some(group) = &self.group else { return };
        let mut members = group.members.clone();
        let used = members[group.used].clone();
        members.retain(|member| !Rc::ptr_eq(member, server));
        if members.len() < group.members.len() {
            let at = members.iter().position(|member| Rc::ptr_eq(member, &used));
            self.stand_in(members, at.unwrap_or(0));
        }
    }

    /// A flow goes to a server. If there is no answer, someone has to look what is wrong.
    pub fn expect_answer(&mut self, server: &Server) {
        if self.group.as_ref().is_some_and(|group| group.is_used(server)) {
            self.look_at(self.now + SILENCE);
        }
    }

    /// Something that has begun at `since` got no answer from a server, or not even a connection.
    pub fn doubt(&mut self, server: &Server, since: u64, is_far: bool) {
        if self.group.as_mut().is_some_and(|group| group.doubt(server, since, is_far)) {
            self.again.push((GROUP, Token::default()));
        }
    }

    /// Looks again at some time, if that is not going to happen before.
    fn look_at(&mut self, at: u64) {
        if let Some(group) = &mut self.group
            && (group.wake == 0 || at < group.wake)
        {
            group.wake = at;
            self.wake_at(at, GROUP);
        }
    }

    /// Whoever was asked whether he works has said something, or never will.
    pub fn probed(&mut self, token: Token, works: bool) {
        if let Some(group) = &mut self.group {
            group.hear(token, works, self.now);
            self.again.push((GROUP, Token::default()));
        }
    }

    fn stop_asking(&mut self, tokens: Vec<Token>) {
        for token in tokens {
            self.finish(token, "nobody needs its answer any more");
        }
    }

    /// Timers are gone, so it looks right away.
    pub fn recover_group(&mut self) {
        if let Some(group) = &mut self.group {
            group.wake = 0;
            self.again.push((GROUP, Token::default()));
        }
    }

    /// Does what has to be done so that apps have a server that works.
    pub fn look_around(&mut self) {
        stumble();
        loop {
            let waiting = self.first_waiting();
            let Some(group) = &mut self.group else { return };
            if group.wake <= self.now {
                group.wake = 0;
            }
            let mut over = group.too_late(self.now);
            let step = group.step(self.now, self.asleep, waiting, &mut over);
            self.stop_asking(over);
            match step {
                Step::Ask(member) => {
                    if let Err(error) = self.ask_member(member) {
                        note!(Debug, "it does not work: {error:#}");
                        if let Some(group) = &mut self.group {
                            group.fails(member, self.now);
                        }
                    }
                }
                Step::Use { before, is_better } => self.change(before, is_better),
                Step::Wait(at) => return self.look_at(at.max(self.now + 1)),
                Step::Rest => return,
            }
        }
    }

    /// When the first flow has begun that has no answer, since the last one that has come from the server in use.
    fn first_waiting(&mut self) -> Option<u64> {
        let used = self.chosen.clone()?;
        let mut first = None;
        for token in self.flows.tokens() {
            let Some(flow) = self.flows.get(token) else { continue };
            if flow.waits_at(&used) && flow.since >= used.good.get() && first.is_none_or(|first| flow.since < first) {
                first = Some(flow.since);
            }
        }
        first
    }

    /// Fetches something through a server only to see whether it works.
    fn ask_member(&mut self, member: usize) -> Result<()> {
        let Some(group) = &self.group else { return Ok(()) };
        let server = group.members[member].clone();
        note!(Debug, "does {} work?", server.tag);
        let watch = self.watch.clone();
        let token = self.flows.reserve();
        let mut flow = Flow::probe(token, server, watch.place.clone(), watch.question.as_bytes(), self.now);
        if let Err(error) = self.send_to_server(&mut flow, TCP) {
            self.flows.release(token);
            return Err(error);
        }
        self.flows.put(token, Box::new(flow));
        self.again.push((FLOW, token));
        if let Some(group) = &mut self.group {
            group.asks(member, token, self.now);
        }
        Ok(())
    }

    /// Another server is in use from now on. Whoever has no answer yet goes there, too.
    fn change(&mut self, before: usize, is_better: bool) {
        let Some(group) = &self.group else { return };
        let (old, new) = (group.members[before].clone(), group.members[group.used].clone());
        if is_better {
            note!(Warning, "{} works again and takes the place of {}", new.tag, old.tag);
        } else {
            note!(Warning, "{} does not answer, so {} takes its place", old.tag, new.tag);
        }
        self.chosen = Some(new.clone());
        self.leave_old_ways();
        self.stop_buses(&old);
        for token in self.flows.tokens() {
            let Some(flow) = self.flows.get(token) else { continue };
            flow.turn_to(&old, &new);
            let is_there = flow.server.as_ref().is_some_and(|server| Rc::ptr_eq(server, &old));
            let (begins, ends) = match flow.near {
                // The next question opens another one, and the next datagram does that as well.
                Near::Names(_) => (false, true),
                Near::Session(_) => (false, !is_better),
                Near::Bus(..) | Near::Question(..) | Near::Probe => (false, false),
                Near::App(_) => (!is_better && flow.waits_at(&old), false),
            };
            if !is_there || !(begins || ends) {
                continue;
            }
            let Some(mut flow) = self.flows.take(token) else { continue };
            match self.move_to(&mut flow, &new) {
                Ok(()) => {
                    self.flows.put(token, flow);
                    self.again.push((FLOW, token));
                }
                Err(error) => self.end(None, *flow, &error),
            }
        }
        if !is_better {
            self.check_all(&old);
        }
    }

    /// Has the flow of an app begin once more at another server, if nobody can have noticed anything of it.
    fn move_to(&mut self, flow: &mut Flow, server: &Rc<Server>) -> Result<()> {
        let sent = flow.sent.take().filter(|sent| sent.is_harmless && !flow.uploaded);
        let sent = sent.filter(|_| matches!(flow.near, Near::App(_)));
        let sent = sent.context("another server has taken the place of its own")?.words;
        self.withdraw(flow, Token::default(), true);
        self.get_off(flow);
        flow.put_back(sent);
        (flow.rides, flow.started, flow.moves) = (false, false, 0);
        flow.server = Some(server.clone());
        self.send_to_server(flow, flow.command)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// Some servers, and a clock.
    struct World {
        group: Group,
        now: u64,
        asleep: u64,
        waiting: Option<u64>,
        over: Vec<Token>,
    }

    fn token(member: usize) -> Token {
        Token::fixed(member)
    }

    impl World {
        fn new(count: usize) -> Self {
            let member = |_| Rc::new(config::test_server(json!({ "network": "raw" })));
            let group = Group::new((0..count).map(member).collect(), 0, RETURN, 0);
            Self { group, now: 100_000, asleep: 0, waiting: None, over: Vec::new() }
        }

        /// Time goes on until there is something to wait for. Returns who was asked, and what comes next.
        fn after(&mut self, time: u64) -> (Vec<usize>, Step) {
            self.now += time;
            let mut asked = Vec::new();
            loop {
                self.over.extend(self.group.too_late(self.now));
                match self.group.step(self.now, self.asleep, self.waiting, &mut self.over) {
                    Step::Ask(member) => {
                        self.group.asks(member, token(member), self.now);
                        asked.push(member);
                    }
                    Step::Wait(at) => return (asked, Step::Wait(at - self.now)),
                    step => return (asked, step),
                }
            }
        }

        fn doubt(&mut self, member: usize, is_far: bool) -> bool {
            let server = self.group.members[member].clone();
            self.group.doubt(&server, self.now, is_far)
        }

        fn answers(&mut self, member: usize) {
            self.group.members[member].good.set(self.now);
            self.group.hear(token(member), true, self.now);
        }

        fn fails(&mut self, member: usize) {
            self.group.hear(token(member), false, self.now);
        }

        /// The one in use cannot be reached any more, but `next` can.
        fn moves_on(&mut self, next: usize) {
            let used = self.group.used;
            self.doubt(used, true);
            assert_eq!(self.after(0).0[0], used);
            self.fails(used);
            let first = self.after(0).0[0];
            assert_eq!(first, next);
            self.answers(next);
            assert_eq!(self.after(0).0, [used]);
            self.fails(used);
            assert_eq!(self.after(0).1, Step::Use { before: used, is_better: false });
            assert_eq!(self.group.used, next);
        }
    }

    #[test]
    fn places_look_like_others() {
        let watch = Watch::new(USUAL, None).unwrap();
        assert_eq!(watch.place, Target::named("www.gstatic.com", 80));
        let question = "GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n";
        assert_eq!(watch.question, question);
        assert!(Watch::new("http://[2001:db8::1]:81?a", None).is_err());
        let watch = Watch::new("http://192.0.2.1:81", Some(5)).unwrap();
        assert_eq!(watch.back, (5, RETURN.1));
        assert_eq!(watch.place, Target::at("192.0.2.1".parse().unwrap(), 81));
        assert!(watch.question.starts_with("GET / HTTP/1.1\r\nHost: 192.0.2.1:81\r\n"));
        assert!(Watch::new("https://a.test/", None).is_err() && Watch::new("http://a.test/ b", None).is_err());
    }

    #[test]
    fn nobody_is_asked_without_a_reason() {
        let mut world = World::new(3);
        assert_eq!(world.after(0), (vec![], Step::Rest));
        world.waiting = Some(world.now);
        assert_eq!(world.after(1_000), (vec![], Step::Wait(2_000)));
        // The server has answered.
        world.waiting = None;
        assert_eq!(world.after(2_000), (vec![], Step::Rest));
    }

    #[test]
    fn a_server_that_answers_stays() {
        let mut world = World::new(2);
        world.waiting = Some(world.now);
        assert_eq!(world.after(3_000), (vec![0], Step::Wait(1_000)));
        world.waiting = None;
        world.now += 300;
        world.answers(0);
        assert_eq!(world.after(0), (vec![], Step::Rest));
        assert!(world.over.is_empty() && world.group.used == 0);
        // Now it is above suspicion for a while, unless there is no connection to it.
        world.now += 1_000;
        assert!(world.doubt(0, false));
        assert_eq!(world.after(0), (vec![], Step::Wait(9_000)));
        assert!(!world.doubt(0, false) && world.doubt(0, true));
        assert_eq!(world.after(0), (vec![], Step::Wait(1_000)));
        assert_eq!(world.after(1_000).0, [0]);
        world.now += 100;
        world.answers(0);
        assert_eq!(world.after(1), (vec![], Step::Rest));
        // It has shown that already, so the time is longer.
        world.now += 1;
        world.doubt(0, false);
        assert_eq!(world.after(0), (vec![], Step::Wait(19_999)));
        // Somebody has got an answer in the meantime.
        world.now += 1;
        world.answers(0);
        assert_eq!(world.after(30_000), (vec![], Step::Rest));
    }

    #[test]
    fn another_one_takes_the_place_of_a_silent_server() {
        let mut world = World::new(3);
        world.waiting = Some(world.now);
        assert_eq!(world.after(3_000), (vec![0], Step::Wait(1_000)));
        assert_eq!(world.after(1_000), (vec![1], Step::Wait(1_000)));
        assert_eq!(world.after(1_000), (vec![2], Step::Wait(8_000)));
        world.now += 1_500;
        world.answers(2);
        // As much time for the one in use as the other one needed.
        assert_eq!(world.after(0), (vec![], Step::Wait(1_500)));
        world.now += 500;
        world.answers(1);
        assert_eq!(world.after(999), (vec![], Step::Wait(1)));
        assert_eq!(world.after(1), (vec![], Step::Use { before: 0, is_better: false }));
        // The better one of the two.
        assert_eq!((world.group.used, world.over), (1, vec![token(0)]));
    }

    #[test]
    fn nobody_waits_for_a_server_that_is_known_to_be_gone() {
        let mut world = World::new(3);
        assert!(world.doubt(0, true) && !world.doubt(0, true) && !world.doubt(1, true));
        assert_eq!(world.after(0), (vec![0], Step::Wait(1_000)));
        world.fails(0);
        assert_eq!(world.after(50), (vec![1], Step::Wait(1_000)));
        world.fails(1);
        assert_eq!(world.after(50).0, [2]);
        world.answers(2);
        // Perhaps there was no network at first.
        assert_eq!(world.after(100), (vec![0], Step::Wait(900)));
        world.fails(0);
        assert_eq!(world.after(50).1, Step::Use { before: 0, is_better: false });
        assert_eq!(world.group.used, 2);
    }

    #[test]
    fn a_network_that_has_just_come_back_changes_nothing() {
        let mut world = World::new(2);
        world.doubt(0, true);
        world.after(0);
        world.fails(0);
        assert_eq!(world.after(0).0, [1]);
        world.answers(1);
        assert_eq!(world.after(300).0, [0]);
        world.now += 200;
        world.answers(0);
        assert_eq!(world.after(0), (vec![], Step::Rest));
        assert_eq!(world.group.used, 0);
    }

    #[test]
    fn without_a_network_nothing_changes() {
        let mut world = World::new(2);
        for rest in [4_000, 8_000, 16_000, 30_000, 30_000] {
            world.doubt(0, true);
            world.waiting = Some(world.now - SILENCE);
            assert_eq!(world.after(0).0, [0]);
            world.fails(0);
            assert_eq!(world.after(0).0, [1]);
            world.fails(1);
            assert_eq!(world.after(0), (vec![], Step::Wait(rest)));
            world.now += rest;
        }
        assert_eq!(world.group.used, 0);
        // As soon as someone answers, that is forgotten.
        world.waiting = None;
        world.doubt(0, true);
        assert_eq!(world.after(0).0, [0]);
        world.now += 1;
        world.answers(0);
        assert_eq!((world.after(0).1, world.group.vain), (Step::Rest, 0));
        // The clock goes on while the phone sleeps.
        world.doubt(0, true);
        assert_eq!(world.after(0), (vec![], Step::Wait(2_000)));
        world.asleep += 2_000;
        assert_eq!(world.after(0).0, [0]);
    }

    #[test]
    fn whoever_never_answers_is_given_up() {
        let mut world = World::new(2);
        world.waiting = Some(world.now);
        world.after(3_000);
        assert_eq!(world.after(1_000), (vec![1], Step::Wait(9_000)));
        assert_eq!(world.after(9_000), (vec![], Step::Wait(1_000)));
        assert_eq!(world.over, [token(0)]);
        assert_eq!(world.after(1_000), (vec![], Step::Wait(4_000)));
        assert_eq!(world.over, [token(0), token(1)]);
    }

    #[test]
    fn a_better_server_comes_back() {
        let mut world = World::new(3);
        world.moves_on(1);
        // Somebody only looks when a flow begins.
        assert_eq!(world.after(119_999), (vec![], Step::Rest));
        assert_eq!(world.after(1), (vec![0], Step::Wait(10_000)));
        world.fails(0);
        assert_eq!(world.after(100), (vec![], Step::Rest));
        assert_eq!(world.after(239_999), (vec![], Step::Rest));
        // The phone may sleep in the meantime.
        world.asleep += 1;
        assert_eq!(world.after(0).0, [0]);
        world.answers(0);
        assert_eq!(world.after(200).1, Step::Use { before: 1, is_better: true });
        assert_eq!(world.group.used, 0);
        // It fails again at once, so the next time it has to wait longer.
        world.now += CALM;
        world.moves_on(1);
        assert_eq!(world.after(479_999), (vec![], Step::Rest));
        assert_eq!(world.after(1).0, [0]);
        // The one in use fails while somebody looks for a better one.
        world.now += 5_000;
        world.waiting = Some(world.now);
        assert_eq!(world.after(0), (vec![], Step::Wait(3_000)));
        world.waiting = None;
        world.doubt(1, true);
        assert_eq!(world.after(0).0, [1]);
        assert_eq!(world.over.pop(), Some(token(0)));
    }

    #[test]
    fn failover_orders_healthy_backups_ahead_of_failed_ones() {
        let mut world = World::new(3);
        world.group.failed[1] = 2;
        world.doubt(0, true);
        assert_eq!(world.after(0).0, [0]);
        world.fails(0);
        // Member 2 has fewer failures than member 1, so it is tried first.
        assert_eq!(world.after(0).0, [2]);
        world.answers(2);
        assert_eq!(world.after(0).0, [0]);
        world.fails(0);
        assert_eq!(world.after(0).1, Step::Use { before: 0, is_better: false });
        assert_eq!(world.group.used, 2);
    }

    #[test]
    fn failover_prefers_lower_latency_healthy_backups() {
        let mut world = World::new(3);
        world.group.rtt_ms[1] = 900;
        world.group.rtt_ms[2] = 120;
        world.doubt(0, true);
        assert_eq!(world.after(0).0, [0]);
        world.fails(0);
        assert_eq!(world.after(0).0, [2]);
        world.answers(2);
        assert_eq!(world.after(0).0, [0]);
        world.fails(0);
        assert_eq!(world.after(0).1, Step::Use { before: 0, is_better: false });
        assert_eq!(world.group.used, 2);
        world.group.reset_network(world.now);
        assert_eq!(world.group.rtt_ms, [0, 0, 0]);
    }

    #[test]
    fn reset_network_clears_backoff_and_schedules_return_probe() {
        let mut world = World::new(3);
        world.moves_on(1);
        world.group.backs = 4;
        world.group.vain = 3;
        world.group.failed[0] = 2;
        assert_eq!(world.group.reset_network(world.now), Some(3_000));
        assert_eq!((world.group.backs, world.group.vain, world.group.failed[0]), (0, 0, 0));
        assert!(world.after(2_999).0.is_empty());
        assert_eq!(world.after(1).0, [0]);
    }
}
