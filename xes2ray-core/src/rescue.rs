//! What happens after a mistake of ours, like an index that is too large. Whatever was being worked on is
//! gone then, and the log tells where that was. Everything else goes on.

use std::collections::HashSet;
use std::ffi::{c_int, c_void};
use std::mem;
use std::panic;

use anyhow::{Result, anyhow, ensure};

use crate::conn::Phase;
use crate::core::{APP, CONN, Core, FLOW, LOOKUP, SESSION4};
use crate::flow::Stage;
use crate::log::{self, Level};
use crate::slab::Token;

/// After so many mistakes in such a time (in milliseconds) it is better to begin anew.
const MANY: usize = 20;
const TIME: u64 = 60_000;
/// How many functions the log shows at most.
const MOST: usize = 48;

type Step = extern "C" fn(*mut c_void, *mut c_void) -> c_int;

unsafe extern "C" {
    /// Where the program is in memory.
    static __ehdr_start: u8;

    /// Calls `step` for each function that has not returned yet.
    fn _Unwind_Backtrace(step: Step, steps: *mut c_void) -> c_int;
    #[cfg(not(target_arch = "arm"))]
    fn _Unwind_GetIP(place: *mut c_void) -> usize;
    #[cfg(target_arch = "arm")]
    fn _Unwind_VRS_Get(place: *mut c_void, class: c_int, register: u32, kind: c_int, value: *mut c_void) -> c_int;
}

/// Lets the log tell about mistakes. The daemon looks for these words.
pub fn watch() {
    panic::set_hook(Box::new(|mistake| {
        let place = mistake.location().map(|place| format!("{}:{}: ", place.file(), place.line())).unwrap_or_default();
        let what = mistake.payload_as_str().unwrap_or("nobody knows what");
        log::write(Some(Level::Error), format_args!("mistake: {place}{what}"));
        log::write(Some(Level::Error), format_args!("the way there:{}", way()));
    }));
}

/// The places in the program that have led here. Together with its symbols they show the names of functions.
/// The standard library would look for these names itself, and needs 30 MiB for that.
fn way() -> String {
    extern "C" fn step(place: *mut c_void, steps: *mut c_void) -> c_int {
        let steps = unsafe { &mut *steps.cast::<Vec<usize>>() };
        #[cfg(not(target_arch = "arm"))]
        let place = unsafe { _Unwind_GetIP(place) };
        #[cfg(target_arch = "arm")]
        let place = {
            let mut value = 0u32;
            // The program counter, whose last bit tells which kind of instructions there are.
            unsafe { _Unwind_VRS_Get(place, 0, 15, 0, (&raw mut value).cast()) };
            value as usize & !1
        };
        steps.push(place);
        c_int::from(steps.len() >= MOST)
    }
    let mut steps: Vec<usize> = Vec::with_capacity(MOST);
    unsafe { _Unwind_Backtrace(step, (&raw mut steps).cast()) };
    let start = &raw const __ehdr_start as usize;
    // It goes on behind the call. Others, like the C library, are far away.
    let ours = steps.into_iter().map(|step| step.wrapping_sub(start + 1)).filter(|step| *step < 64 << 20);
    ours.map(|step| format!(" {step:#x}")).collect()
}

impl Core {
    /// Puts everything in order that a mistake has left behind.
    pub fn recover(&mut self) -> Result<()> {
        self.mistakes.retain(|time| self.now - time < TIME);
        self.mistakes.push(self.now);
        ensure!(self.mistakes.len() < MANY, "there were too many mistakes");
        self.renew_buffers();

        // Nobody brings back what was taken out.
        self.flows.clean();
        self.buses.clean();
        self.kcps.clean();
        self.conns.clean();
        self.pipes.clean();
        self.sessions.clean();
        self.relays.clean();
        self.asks.clean();
        self.lookups.clean();
        self.callers.clean();
        self.clients.retain(|_, session| self.sessions.is_known(*session));
        for server in self.servers.iter().cloned().chain(self.names.web_servers()) {
            server.pool.borrow_mut().retain(|conn| self.conns.is_known(*conn));
        }

        let mut named = HashSet::new();
        for token in self.lookups.tokens() {
            let Some(lookup) = self.lookups.get(token) else { continue };
            named.extend(lookup.waiting());
            if lookup.is_new() {
                self.again.push((LOOKUP, token));
            }
        }
        self.recover_streams();
        self.recover_flows(&named);
        self.recover_buses();
        for token in self.kcps.tokens() {
            let Some(kcp) = self.kcps.get(token) else { continue };
            kcp.watch_again(&self.epoll, token)?;
            self.again.push((crate::core::KCP, token));
        }
        self.recover_conns(&named);
        self.recover_group();
        for token in self.pipes.tokens() {
            let Some(pipe) = self.pipes.get(token) else { continue };
            pipe.watch_again(&self.epoll, token)?;
            self.again.push((APP, token));
        }
        for token in self.asks.tokens() {
            let Some(ask) = self.asks.get(token) else { continue };
            ask.watch_again(&self.epoll, token)?;
        }
        self.begin_timers()
    }

    /// The flows that are left. Some have lost their connection.
    fn recover_flows(&mut self, named: &HashSet<Token>) {
        let nobody = Token::default();
        let mut relays = HashSet::new();
        self.held = 0;
        for token in self.flows.tokens() {
            let Some(flow) = self.flows.get(token) else { continue };
            self.held += flow.held;
            let mut has_lost = |conn| conn != nobody && !self.conns.is_known(conn);
            let is_over = match flow.stage {
                Stage::Naming => !named.contains(&token),
                Stage::Relay(relay) => {
                    relays.insert(relay);
                    !self.relays.is_known(relay)
                }
                Stage::Open if flow.downloaded => false,
                Stage::Open if !flow.started => {
                    if has_lost(flow.conn) || has_lost(flow.lane) {
                        (flow.conn, flow.lane, flow.waiting) = (nobody, nobody, false);
                    }
                    false
                }
                Stage::Open if has_lost(flow.conn) => true,
                Stage::Open if flow.posts.iter().filter_map(|post| post.place).any(|place| has_lost(place.0)) => true,
                Stage::Open if has_lost(flow.lane) => {
                    // Perhaps a part of its upload has been there.
                    let is_incomplete = flow.upload != 0;
                    (flow.lane, flow.waiting) = (nobody, false);
                    is_incomplete
                }
                _ => false,
            };
            if is_over || flow.watch_again(&self.epoll).is_err() {
                self.abandon(token);
            } else {
                self.again.push((FLOW, token));
            }
        }
        for relay in self.relays.tokens() {
            let is_inside = self.relays.get(relay).is_some_and(|relay| relay.line.is_some());
            if !is_inside && !relays.contains(&relay) {
                self.close_relay(relay);
            }
        }
    }

    /// The connections that are left. Some have lost their flows.
    fn recover_conns(&mut self, named: &HashSet<Token>) {
        let streams = self.kcps.tokens();
        let owners: HashSet<_> = streams.into_iter().filter_map(|token| Some(self.kcps.get(token)?.owner)).collect();
        for token in self.conns.tokens() {
            let Some(conn) = self.conns.get(token) else { continue };
            for list in &mut conn.waiting {
                list.retain(|flow| self.flows.is_known(*flow));
            }
            for (stream, flow, _) in conn.streams.list.clone() {
                if !self.flows.is_known(flow) {
                    conn.cancel(stream, flow);
                }
            }
            if conn.flow != Token::default() && !self.flows.is_known(conn.flow) {
                conn.broken.get_or_insert_with(|| anyhow!("its flow is lost"));
            }
            if conn.server.kcp.is_some()
                && matches!(conn.phase, Phase::Connecting(_)) | conn.socket.is_some()
                && !owners.contains(&token)
            {
                // An end would look as if the server had said everything.
                conn.broken.get_or_insert_with(|| anyhow!("its stream is lost"));
            }
            if matches!(conn.phase, Phase::Naming) && !named.contains(&token) {
                conn.broken.get_or_insert_with(|| anyhow!("nobody looks for its addresses"));
            }
            if let Err(error) = conn.watch_again(&self.epoll) {
                conn.broken.get_or_insert(error);
            }
            conn.dirty = false;
            self.again.push((CONN, token));
        }
    }

    /// Looks for flows that wait for something that is gone, which would be for ever. Only for tests.
    #[cfg(feature = "mistakes")]
    pub fn audit(&mut self) {
        let nobody = Token::default();
        let mut waiting = HashSet::new();
        for token in self.conns.tokens() {
            let Some(conn) = self.conns.get(token) else { continue };
            waiting.extend(conn.waiting.iter().flatten().map(|flow| (token, *flow)));
        }
        let queued: HashSet<_> = self.again.iter().filter(|(kind, _)| *kind == FLOW).map(|(_, token)| *token).collect();
        for token in self.flows.tokens() {
            let Some(flow) = self.flows.get(token) else { continue };
            if flow.stage != Stage::Open || flow.rides || flow.timer.wake > self.now || queued.contains(&token) {
                continue;
            }
            let (conn, lane, stream) = (flow.conn, flow.lane, flow.stream);
            let speaks = !flow.uploaded && (flow.readable || flow.waiting) || flow.lost().is_some();
            let is_shared = flow.server.as_ref().is_some_and(|server| server.transport.http().is_some());
            let what = if flow.waiting && !waiting.contains(&(lane, token)) {
                "waits for a connection that does not know it"
            } else if flow.waiting && !is_shared && self.conns.get(lane).is_some_and(|conn| conn.takes_more()) {
                "waits though nothing is in its way"
            } else if speaks && lane == nobody {
                "has something to say, but no connection"
            } else if is_shared && !flow.downloaded && conn != lane && stream == 0 && !waiting.contains(&(conn, token))
            {
                "waits for an answer it has not asked for"
            } else if !flow.downloaded && stream != 0 && !self.conns.is_known(conn) {
                "waits for an answer from a connection that is gone"
            } else {
                continue;
            };
            log::write(Some(Level::Error), format_args!("audit: a flow {what}"));
            if let Some(flow) = self.flows.get(token) {
                // Once is enough.
                flow.timer.wake = u64::MAX;
            }
        }
    }

    fn begin_timers(&mut self) -> Result<()> {
        self.forget_timers();
        macro_rules! arm {
            ($things:ident, $kind:expr) => {
                for token in self.$things.tokens() {
                    let Some(thing) = self.$things.get(token) else { continue };
                    let mut timer = mem::take(&mut thing.timer).begin();
                    self.arm(&mut timer, $kind, token);
                    if let Some(thing) = self.$things.get(token) {
                        thing.timer = timer;
                    }
                }
            };
        }
        arm!(flows, FLOW);
        arm!(conns, CONN);
        arm!(sessions, SESSION4);
        arm!(buses, crate::core::BUS);
        arm!(kcps, crate::core::KCP);
        arm!(pipes, APP);
        arm!(asks, crate::core::ASK);
        arm!(lookups, LOOKUP);
        self.keep_clean();
        self.open_doors()
    }
}

/// Makes a mistake now and then, for tests of all this: `STUMBLE=100:15` means at every hundredth chance on
/// average, and fifteen times.
#[cfg(feature = "mistakes")]
pub fn stumble() {
    use std::cell::Cell;
    use std::sync::LazyLock;
    static PLAN: LazyLock<(u64, u64)> = LazyLock::new(|| {
        let plan = std::env::var("STUMBLE").unwrap_or_default();
        let mut numbers = plan.split(':').filter_map(|number| number.parse().ok());
        (numbers.next().unwrap_or(1), numbers.next().unwrap_or(0))
    });
    thread_local! {
        static STATE: Cell<(u64, u64, u64)> = const { Cell::new((88_172_645_463_325_252, 0, 0)) };
    }
    let (mut seed, mut left, done) = STATE.get();
    if done == PLAN.1 {
        return;
    }
    if left > 0 {
        STATE.set((seed, left - 1, done + u64::from(left == 1)));
        assert!(left > 1, "a stumble");
        return;
    }
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;
    left = 1 + seed % (2 * PLAN.0);
    STATE.set((seed, left, done));
}

#[cfg(not(feature = "mistakes"))]
#[inline(always)]
pub fn stumble() {}
