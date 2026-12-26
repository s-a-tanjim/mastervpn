//! Runs every file under `fuzz/corpus` and `fuzz/regressions` through its
//! target on stable Rust.
use mastervpn_fuzz_targets::{TARGETS, Target};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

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
    let accepts = |file: &&PathBuf| {
        // Shown when the target panics.
        println!("{}", file.display());
        let data = fs::read(file).unwrap();
        assert!(data.len() <= target.max_len, "longer than libFuzzer reads");
        (target.run)(&data)
    };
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
