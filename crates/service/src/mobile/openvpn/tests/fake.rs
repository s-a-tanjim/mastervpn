//! An engine that follows a script, behind the C functions of the adapter.
use super::*;
use crate::openvpn_engine::Library;
use std::{
    cell::RefCell,
    collections::VecDeque,
    os::{
        fd::{BorrowedFd, IntoRawFd, OwnedFd},
        unix::net::UnixDatagram as StdUnixDatagram,
    },
    sync::{Mutex, MutexGuard},
};
use tokio::net::UnixDatagram;

/// More than the pump's socket holds.
const LAST_PACKETS: usize = 2_000;

/// What the engine did or was told, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Step {
    Created,
    /// With so many settings established by then.
    Started {
        established: usize,
    },
    Lent,
    Approved,
    Rejected,
    Packets {
        established: usize,
    },
    Joined,
    /// Whether somebody took all it still wrote.
    Destroyed {
        drained: bool,
    },
}

/// What one engine handle goes through.
#[derive(Clone)]
pub(super) struct Attempt {
    /// How many sockets it opens before the server answers.
    pub sockets: u64,
    /// It opens them to another address than the pinned one.
    pub redirected: bool,
    /// The server asks a dynamic challenge.
    pub challenge: bool,
    /// The server holds the attempt for a web sign-in.
    pub waits: bool,
    /// `pyxis_failure` instead of an answer.
    pub failure: u32,
    pub tun: Option<abi::TunOffer>,
}

impl Attempt {
    pub(super) fn good() -> Self {
        Self {
            sockets: 1,
            redirected: false,
            challenge: false,
            waits: false,
            failure: 0,
            tun: Some(offer(ADDRESS, &[DNS], 1400)),
        }
    }
}

pub(super) fn ip(address: &str) -> abi::Ip {
    let mut bytes = [0; 16];
    let family = match address.parse().unwrap() {
        IpAddr::V4(address) => {
            bytes[..4].copy_from_slice(&address.octets());
            4
        }
        IpAddr::V6(address) => {
            bytes = address.octets();
            6
        }
    };
    abi::Ip { family, bytes }
}

/// Settings as a server pushes them, with a route the user did not choose.
pub(super) fn offer(address: &str, dns: &[&str], mtu: u32) -> abi::TunOffer {
    let mut offer = abi::TunOffer {
        generation: 1,
        state: TUN_REVIEW,
        mtu,
        route_metric: -1,
        allow_ipv4: 1,
        allow_ipv6: 1,
        remote: ip("198.51.100.1"),
        address_count: 1,
        route_count: 1,
        dns_count: dns.len() as u32,
        domain_count: 2,
        ..Default::default()
    };
    offer.addresses[0] = abi::Address {
        local: ip(address),
        prefix: 24,
        gateway: ip("10.9.0.1"),
        net30: 0,
    };
    offer.routes[0] = abi::Route {
        network: ip("172.16.0.0"),
        prefix: 12,
        metric: -1,
        exclude: 0,
    };
    for (slot, server) in offer.dns.iter_mut().zip(dns) {
        slot.address = ip(server);
    }
    // The second is no name for a system to search.
    let names = ["corp.example", "not a name"];
    for (slot, name) in offer.domains.iter_mut().zip(names) {
        slot[..name.len()].copy_from_slice(name.as_bytes());
    }
    offer
}

/// What the engine publishes only after a look found nothing.
#[derive(Clone, Copy)]
pub(super) enum Late {
    /// `pyxis_failure`.
    Failure(u32),
    Challenge,
}

#[derive(Default)]
struct Record {
    attempts: VecDeque<Attempt>,
    steps: Vec<Step>,
    credentials: Vec<(String, String)>,
    answers: Vec<String>,
    flags: Vec<u32>,
    /// `pyxis_failure` of the engine that runs now.
    failure: u32,
    /// The next look at the tunnel finds it closed, and this right after it.
    late: Option<Late>,
    /// The engine's end of the pump's socket pair.
    packets: Option<StdUnixDatagram>,
}

/// What all engines of one test have in common.
pub(super) struct Office {
    host: Arc<FakeHost>,
    record: Mutex<Record>,
}

thread_local! {
    /// The office of the test on this thread: the C function that makes a
    /// handle is given nothing to find it by.
    static OFFICE: RefCell<Option<Arc<Office>>> = const { RefCell::new(None) };
}

impl Office {
    pub(super) fn new(host: Arc<FakeHost>, attempts: Vec<Attempt>) -> Arc<Self> {
        let office = Arc::new(Self {
            host,
            record: Mutex::new(Record {
                attempts: attempts.into(),
                ..Default::default()
            }),
        });
        OFFICE.set(Some(office.clone()));
        office
    }

    fn record(&self) -> MutexGuard<'_, Record> {
        self.record.lock().unwrap()
    }

    fn note(&self, step: Step) {
        self.record().steps.push(step);
    }

    fn established(&self) -> usize {
        self.host.system().established.len()
    }

    pub(super) fn steps(&self) -> Vec<Step> {
        self.record().steps.clone()
    }

    pub(super) fn credentials(&self) -> Vec<(String, String)> {
        self.record().credentials.clone()
    }

    pub(super) fn answers(&self) -> Vec<String> {
        self.record().answers.clone()
    }

    pub(super) fn flags(&self) -> Vec<u32> {
        self.record().flags.clone()
    }

    /// The running engine reports this `pyxis_failure`.
    pub(super) fn fail(&self, failure: u32) {
        self.record().failure = failure;
    }

    /// The running engine closes its tunnel between two looks of one poll.
    pub(super) fn close_with(&self, late: Late) {
        self.record().late = Some(late);
    }

    /// The engine's side of the tunnel, for the test to be the server.
    pub(super) fn packets(&self) -> UnixDatagram {
        let record = self.record();
        let packets = record.packets.as_ref().unwrap().try_clone().unwrap();
        packets.set_nonblocking(true).unwrap();
        UnixDatagram::from_std(packets).unwrap()
    }

    pub(super) fn library(&self) -> Arc<Library> {
        Arc::new(Library {
            create,
            credentials,
            pin,
            pin_resolved,
            pin_proxy,
            start,
            transport_read,
            #[cfg(target_os = "macos")]
            transport_approve_interface,
            transport_lend,
            transport_reject,
            transport_approve_protected,
            tun_read,
            #[cfg(target_os = "macos")]
            tun_approve,
            tun_approve_packets,
            snapshot,
            failure_reason,
            auth_read,
            #[cfg(target_os = "macos")]
            sign_in_read,
            auth_join,
            auth_reply,
            destroy,
        })
    }
}

/// One handle.
struct Engine {
    office: Arc<Office>,
    script: Attempt,
    target: abi::TransportTarget,
    running: bool,
    /// The socket under review, or the last one.
    socket: Option<socket2::Socket>,
    opened: u64,
    lent: bool,
    /// The host approved the current socket.
    approved: bool,
    refused: bool,
    has_packets: bool,
    joined: bool,
}

impl Engine {
    /// Opens the next socket once the last was approved.
    fn proceed(&mut self) {
        let free = self.opened == 0 || self.approved;
        if self.running && !self.refused && free && self.opened < self.script.sockets {
            let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None);
            self.socket = Some(socket.unwrap());
            self.opened += 1;
            (self.lent, self.approved) = (false, false);
        }
    }

    /// The server has got everything it needs to answer.
    fn reached(&self) -> bool {
        self.approved && self.opened == self.script.sockets
    }

    fn asks(&self) -> bool {
        self.reached() && self.script.challenge
    }
}

fn engine<'a>(handle: Handle) -> &'a mut Engine {
    // SAFETY: made by `create`, used by one caller at a time until `destroy`.
    unsafe { &mut *handle.cast::<Engine>() }
}

fn text(start: *const u8, length: usize) -> String {
    // SAFETY: the caller lends the buffer for this call.
    let bytes = unsafe { std::slice::from_raw_parts(start, length) };
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// `PYXIS_OK` or `PYXIS_INVALID_STATE`.
fn allowed(allowed: bool) -> i32 {
    if allowed { 0 } else { 4 }
}

fn give<T>(out: *mut T, value: T) -> i32 {
    // SAFETY: the caller's out-pointer.
    unsafe { out.write(value) };
    0
}

unsafe extern "C" fn create(
    profile: *const u8,
    length: usize,
    flags: u32,
    info: *mut Info,
    out: *mut Handle,
) -> i32 {
    let office = OFFICE.with_borrow(|office| office.clone().unwrap());
    let script = {
        let mut record = office.record();
        record.steps.push(Step::Created);
        record.flags.push(flags);
        record.failure = 0;
        if record.attempts.len() > 1 {
            record.attempts.pop_front().unwrap()
        } else {
            record.attempts[0].clone()
        }
    };
    let engine = Box::new(Engine {
        office,
        script,
        target: Default::default(),
        running: false,
        socket: None,
        opened: 0,
        lent: false,
        approved: false,
        refused: false,
        has_packets: false,
        joined: false,
    });
    let challenged = text(profile, length).contains("static-challenge");
    let found = Info {
        requires_password: 1,
        static_challenge: challenged.into(),
        challenge_echo: 0,
    };
    give(info, found);
    give(out, Box::into_raw(engine).cast())
}

unsafe extern "C" fn credentials(
    handle: Handle,
    username: *const u8,
    username_length: usize,
    password: *const u8,
    password_length: usize,
    response: *const u8,
    response_length: usize,
) -> i32 {
    let mut record = engine(handle).office.record();
    let username = text(username, username_length);
    let password = text(password, password_length);
    record.credentials.push((username, password));
    if response_length > 0 {
        record.answers.push(text(response, response_length));
    }
    0
}

unsafe extern "C" fn pin(handle: Handle, target: *const abi::TransportTarget) -> i32 {
    let engine = engine(handle);
    // SAFETY: lent for this call.
    engine.target = unsafe { *target };
    if engine.script.redirected {
        engine.target.remote = ip("198.51.100.2");
    }
    0
}

unsafe extern "C" fn pin_resolved(
    handle: Handle,
    _: u32,
    target: *const abi::TransportTarget,
) -> i32 {
    // SAFETY: as for this function.
    unsafe { pin(handle, target) }
}

unsafe extern "C" fn pin_proxy(handle: Handle, proxy: *const abi::Proxy<'_>) -> i32 {
    // SAFETY: lent for this call.
    unsafe { pin(handle, &(*proxy).target) }
}

unsafe extern "C" fn start(handle: Handle) -> i32 {
    let engine = engine(handle);
    let established = engine.office.established();
    engine.office.note(Step::Started { established });
    engine.running = true;
    0
}

unsafe extern "C" fn transport_read(handle: Handle, out: *mut abi::TransportOffer) -> i32 {
    let engine = engine(handle);
    engine.proceed();
    let pending = engine.opened > 0 && !engine.approved && !engine.refused;
    let offer = abi::TransportOffer {
        generation: engine.opened,
        state: if pending { TRANSPORT_REVIEW } else { 0 },
        target: engine.target,
        ..Default::default()
    };
    give(out, offer)
}

unsafe extern "C" fn transport_lend(handle: Handle, generation: u64, out: *mut i32) -> i32 {
    let engine = engine(handle);
    if engine.approved || generation != engine.opened {
        return allowed(false);
    }
    engine.lent = true;
    engine.office.note(Step::Lent);
    let duplicate = engine.socket.as_ref().unwrap().try_clone().unwrap();
    give(out, OwnedFd::from(duplicate).into_raw_fd())
}

unsafe extern "C" fn transport_reject(handle: Handle, generation: u64) -> i32 {
    let engine = engine(handle);
    engine.refused = true;
    engine.office.note(Step::Rejected);
    allowed(generation == engine.opened)
}

unsafe extern "C" fn transport_approve_protected(handle: Handle, generation: u64) -> i32 {
    let engine = engine(handle);
    if !engine.lent || engine.approved || generation != engine.opened {
        return allowed(false);
    }
    engine.approved = true;
    engine.office.note(Step::Approved);
    0
}

unsafe extern "C" fn tun_read(handle: Handle, out: *mut abi::TunOffer) -> i32 {
    let engine = engine(handle);
    let answered = engine.reached() && !engine.script.challenge;
    let mut offer = engine.script.tun.filter(|_| answered).unwrap_or_default();
    if engine.has_packets {
        offer.state = TUN_HANDED_OFF;
    }
    let late = engine.office.record().late.take_if(|_| engine.has_packets);
    if let Some(late) = late {
        offer.state = 0;
        match late {
            Late::Failure(failure) => engine.office.record().failure = failure,
            Late::Challenge => engine.script.challenge = true,
        }
    }
    give(out, offer)
}

unsafe extern "C" fn tun_approve_packets(handle: Handle, generation: u64, end: i32) -> i32 {
    let engine = engine(handle);
    if engine.has_packets || generation != 1 {
        return allowed(false);
    }
    // SAFETY: lent for this call.
    let end = unsafe { BorrowedFd::borrow_raw(end) };
    let packets = StdUnixDatagram::from(end.try_clone_to_owned().unwrap());
    engine.has_packets = true;
    let established = engine.office.established();
    engine.office.note(Step::Packets { established });
    engine.office.record().packets = Some(packets);
    0
}

unsafe extern "C" fn snapshot(handle: Handle, out: *mut abi::Snapshot) -> i32 {
    let engine = engine(handle);
    let failure = if engine.reached() && engine.script.failure != 0 {
        engine.script.failure
    } else {
        engine.office.record().failure
    };
    let ended = failure != 0 || engine.asks();
    let connected = engine.has_packets && !ended;
    let phase = match (engine.running, ended) {
        (false, _) => 0,
        (true, false) => 1,
        (true, true) => 2,
    };
    let state = abi::Snapshot {
        phase,
        event: engine.running.into(),
        stats_available: connected.into(),
        connected: connected.into(),
        connection_generation: engine.has_packets.into(),
        failure,
        ..Default::default()
    };
    give(out, state)
}

unsafe extern "C" fn failure_reason(_: Handle, out: *mut u8, _: usize) -> i32 {
    give(out, 0)
}

unsafe extern "C" fn auth_read(handle: Handle, out: *mut abi::AuthOffer) -> i32 {
    let engine = engine(handle);
    let mut offer = abi::AuthOffer::default();
    if engine.asks() {
        offer.generation = 1;
        offer.state = 2;
        offer.response_required = 1;
        offer.prompt_length = 4;
        offer.prompt[..4].copy_from_slice(b"Code");
    } else if engine.reached() && engine.script.waits {
        offer.generation = 1;
        offer.state = 3;
    }
    give(out, offer)
}

unsafe extern "C" fn auth_join(handle: Handle, generation: u64) -> i32 {
    let engine = engine(handle);
    engine.joined = engine.asks() && generation == 1;
    engine.office.note(Step::Joined);
    allowed(engine.joined)
}

unsafe extern "C" fn auth_reply(
    source: Handle,
    generation: u64,
    _: Handle,
    response: *const u8,
    length: usize,
) -> i32 {
    let source = engine(source);
    let answer = text(response, length);
    source.office.record().answers.push(answer);
    allowed(source.joined && generation == 1)
}

/// As the real one: what it still writes must be taken, or it never returns.
unsafe extern "C" fn destroy(handle: Handle) -> i32 {
    // SAFETY: made by `create`; nobody uses it after this.
    let engine = unsafe { Box::from_raw(handle.cast::<Engine>()) };
    let packets = if engine.has_packets {
        engine.office.record().packets.take()
    } else {
        None
    };
    let drained = packets.is_none_or(|packets| {
        packets.set_nonblocking(false).unwrap();
        packets.set_write_timeout(Some(SOON)).unwrap();
        // To somebody else, so none reaches the TUN.
        let last = packet(HOST, "10.9.0.3", &[0; 1000]);
        (0..LAST_PACKETS).all(|_| packets.send(&last).is_ok())
    });
    engine.office.note(Step::Destroyed { drained });
    0
}

#[cfg(target_os = "macos")]
unsafe extern "C" fn transport_approve_interface(_: Handle, _: u64, _: u32) -> i32 {
    allowed(false)
}

#[cfg(target_os = "macos")]
unsafe extern "C" fn tun_approve(_: Handle, _: u64, _: i32) -> i32 {
    allowed(false)
}

#[cfg(target_os = "macos")]
unsafe extern "C" fn sign_in_read(_: Handle, out: *mut abi::SignInOffer) -> i32 {
    give(out, Default::default())
}
