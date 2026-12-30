//! Runs every file under `fuzz/corpus` and `fuzz/regressions` through its
//! target on stable Rust, then inputs of the largest size made from the corpus.
//! Each input has a limit on its time and on its memory.
use mastervpn_fuzz_targets::{TARGETS, Target};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    collections::BTreeSet,
    fs,
    panic::resume_unwind,
    path::{Path, PathBuf},
    sync::mpsc::{RecvTimeoutError, channel},
    time::Duration,
};

const TIME: Duration = Duration::from_secs(10);
const MEMORY: usize = 256 * 1024 * 1024;

/// The system's allocator, counting what each thread holds.
struct Counting;

thread_local! {
    static HELD: Cell<usize> = const { Cell::new(0) };
    static MOST_HELD: Cell<usize> = const { Cell::new(0) };
}

fn took(size: usize) {
    let _ = HELD.try_with(|held| {
        held.set(held.get().saturating_add(size));
        let _ = MOST_HELD.try_with(|most| most.set(most.get().max(held.get())));
    });
}

fn gave_back(size: usize) {
    let _ = HELD.try_with(|held| held.set(held.get().saturating_sub(size)));
}

// SAFETY: every call goes to the system's allocator unchanged; the counters
// neither allocate nor unwind.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        took(layout.size());
        // SAFETY: the caller's promise.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
        gave_back(layout.size());
        // SAFETY: the caller's promise.
        unsafe { System.dealloc(memory, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Whether the target accepts `data`, within the limits.
fn run(target: &Target, data: Vec<u8>, name: &str) -> bool {
    assert!(data.len() <= target.max_len, "longer than libFuzzer reads");
    let run = target.run;
    let (sender, receiver) = channel();
    let thread = std::thread::spawn(move || {
        MOST_HELD.set(HELD.get());
        let before = HELD.get();
        let accepted = run(&data);
        let _ = sender.send((accepted, MOST_HELD.get() - before));
    });
    match receiver.recv_timeout(TIME) {
        Ok((accepted, memory)) => {
            thread.join().unwrap();
            assert!(memory <= MEMORY, "{name}: {memory} bytes");
            accepted
        }
        // The target panicked.
        Err(RecvTimeoutError::Disconnected) => {
            println!("{name}");
            resume_unwind(thread.join().unwrap_err())
        }
        Err(RecvTimeoutError::Timeout) => panic!("{name}: over {TIME:?}"),
    }
}

/// Inputs as long as the target takes, made from `seed`: its start and its end
/// with parts of it repeated between them, and what most formats skip put
/// before or after it.
fn largest(target: &Target, seed: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let Some(room) = target.max_len.checked_sub(seed.len()) else {
        return Vec::new();
    };
    // One byte less than the longest is what most parsers still take.
    let room = room.saturating_sub(1);
    let filled = |start: usize, part: &[u8], end: usize| {
        let filling = part.iter().copied().cycle().take(room);
        [&seed[..start], &filling.collect::<Vec<_>>(), &seed[end..]].concat()
    };
    let (quarter, half) = (seed.len() / 4, seed.len() / 2);
    let line = seed[..half]
        .iter()
        .rposition(|&byte| byte == b'\n')
        .map_or(0, |at| at + 1);
    let line_end = seed[line..]
        .iter()
        .position(|&byte| byte == b'\n')
        .map_or(seed.len(), |at| line + at + 1);
    let mut inputs = vec![
        ("spaces before", filled(0, b" ", 0)),
        ("comments before", filled(0, b"# comment\n", 0)),
        ("one long token", filled(half, b"a", half)),
        ("zeros after", filled(seed.len(), &[0], seed.len())),
    ];
    if !seed.is_empty() {
        inputs.push(("the whole repeated", filled(seed.len(), seed, seed.len())));
        inputs.push((
            "a line repeated",
            filled(line_end, &seed[line..line_end], line_end),
        ));
    }
    if quarter > 0 {
        inputs.push(("a part repeated", filled(half, &seed[quarter..half], half)));
    }
    if target.name.starts_with("ipc_") {
        // A frame names its length.
        for (_, input) in &mut inputs {
            if let Some(body) = input.len().checked_sub(4) {
                input.splice(..4, (body as u32).to_be_bytes());
            }
        }
        if let Some(body) = seed.get(4..) {
            let length = (body.len() + room) as u32;
            let spaces = vec![b' '; room];
            let input = [&length.to_be_bytes()[..], &spaces, body].concat();
            inputs.push(("spaces before the body", input));
        }
    }
    inputs
}

fn fuzz() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz")
}

/// The files under `directory`, sorted; none when it does not exist.
fn files(directory: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut files: Vec<_> = entries.map(|entry| entry.unwrap().path()).collect();
    files.sort();
    files
}

/// How many of `files` the target accepts.
fn accepted(files: &[PathBuf], target: &Target) -> usize {
    let accepts =
        |file: &&PathBuf| run(target, fs::read(file).unwrap(), &file.display().to_string());
    files.iter().filter(accepts).count()
}

fn replay(name: &str) {
    let target = TARGETS.iter().find(|target| target.name == name).unwrap();
    accepted(&files(&fuzz().join("regressions").join(name)), target);
    let corpus = files(&fuzz().join("corpus").join(name));
    let accepted = accepted(&corpus, target);
    // A format change can leave only seeds that fail the first check.
    assert!(accepted > 0, "no seed of {name} is accepted");
    assert!(accepted < corpus.len(), "no seed of {name} is refused");
    let mut accepted = BTreeSet::new();
    for seed in &corpus {
        for (shape, input) in largest(target, &fs::read(seed).unwrap()) {
            if run(target, input, &format!("{shape}: {}", seed.display())) {
                accepted.insert(shape);
            }
        }
    }
    println!("{name} accepts at its largest: {accepted:?}");
}

macro_rules! replays {
    ($($name:ident),* $(,)?) => {
        const REPLAYED: &[&str] = &[$(stringify!($name)),*];
        $(#[test]
        fn $name() {
            replay(stringify!($name));
        })*
    };
}

replays! {
    app_rules,
    certificate_der,
    certificate_pem,
    claimed_names,
    connect_map,
    dns_answer,
    dns_query,
    host_edit,
    ipc_reply,
    ipc_request,
    openconnect_channel,
    openconnect_report,
    openvpn_profile,
    openvpn_records,
    openvpn_sign_in,
    openvpn_tun_offer,
    other_vpns,
    ppp_link,
    pptp_control,
    pptp_packet,
    pptp_session,
    remote_access_profile,
    sstp_packet,
    sstp_reply,
    sstp_session,
    vici_packet,
    wireguard_profile,
}

/// The most entries a packet of charon's can hold, which are read whole.
#[test]
fn the_largest_vici_packet_stays_within_the_limits() {
    let target = TARGETS
        .iter()
        .find(|target| target.name == "vici_packet")
        .unwrap();
    // A command's answer, then lists of empty items or empty values.
    let list: Vec<u8> = [1, 4, 1, b'l']
        .into_iter()
        .chain(
            [5, 0, 0]
                .into_iter()
                .cycle()
                .take((target.max_len - 6) / 3 * 3),
        )
        .chain([6])
        .collect();
    assert!(run(target, list, "a list of empty items"));
    let values = [3, 1, b'k', 0, 0].into_iter().cycle();
    let values: Vec<u8> = [1]
        .into_iter()
        .chain(values.take((target.max_len - 2) / 5 * 5))
        .collect();
    assert!(run(target, values, "empty values"));
}

#[test]
fn every_target_is_replayed_and_has_a_libfuzzer_binary() {
    let names: BTreeSet<_> = TARGETS
        .iter()
        .map(|target| target.name.to_owned())
        .collect();
    assert_eq!(
        names,
        REPLAYED.iter().map(|&name| name.to_owned()).collect()
    );
    let stems = |directory: &str| -> BTreeSet<String> {
        files(&fuzz().join(directory))
            .iter()
            .map(|path| path.file_stem().unwrap().to_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(stems("fuzz_targets"), names);
    assert_eq!(stems("corpus"), names);
    assert!(stems("regressions").is_subset(&names));
}
