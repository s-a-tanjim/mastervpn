use super::*;

/// SHA-1 of a text shorter than one block.
fn sha1(text: &[u8]) -> [u32; 5] {
    assert!(text.len() < 56);
    let mut block = [0u8; 64];
    block[..text.len()].copy_from_slice(text);
    block[text.len()] = 0x80;
    block[56..].copy_from_slice(&(text.len() as u64 * 8).to_be_bytes());
    let mut words: Vec<u32> = block
        .chunks(4)
        .map(|word| u32::from_be_bytes(word.try_into().unwrap()))
        .collect();
    for at in 16..80 {
        let mixed = words[at - 3] ^ words[at - 8] ^ words[at - 14] ^ words[at - 16];
        words.push(mixed.rotate_left(1));
    }
    let start = [
        0x6745_2301u32,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let [mut a, mut b, mut c, mut d, mut e] = start;
    for (at, word) in words.iter().enumerate() {
        let (mix, constant) = match at / 20 {
            0 => ((b & c) | (!b & d), 0x5A82_7999),
            1 => (b ^ c ^ d, 0x6ED9_EBA1),
            2 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
            _ => (b ^ c ^ d, 0xCA62_C1D6),
        };
        let next = a
            .rotate_left(5)
            .wrapping_add(mix)
            .wrapping_add(e)
            .wrapping_add(constant)
            .wrapping_add(*word);
        (e, d, c, b, a) = (d, c, b.rotate_left(30), a, next);
    }
    let end = [a, b, c, d, e];
    std::array::from_fn(|at| start[at].wrapping_add(end[at]))
}

/// The SID of the service `name`: Windows hashes the upper-case name as
/// UTF-16LE and reads the hash as little-endian numbers.
fn service_sid(name: &str) -> String {
    let name: Vec<u8> = name
        .to_uppercase()
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let parts = sha1(&name).map(|part| part.swap_bytes().to_string());
    format!("S-1-5-80-{}", parts.join("-"))
}

#[test]
fn accounts_are_the_services_own() {
    assert_eq!(
        sha1(b"abc"),
        [
            0xA999_3E36,
            0x4706_816A,
            0xBA3E_2571,
            0x7850_C26C,
            0x9CD0_D89D
        ]
    );
    assert_eq!(ACCOUNT_SID, service_sid(SERVICE));
    assert_eq!(super::super::DNS_CLIENT_SID, service_sid("Dnscache"));
    assert_eq!(ACCOUNT, format!(r"NT SERVICE\{SERVICE}"));
}

#[test]
fn a_service_with_more_rights_than_the_installer_gives_is_not_started() {
    let path = r"C:\Program Files\MasterVPN\service\openconnect\openconnect-helper.exe";
    let sound = || Installed {
        own_process: true,
        account: ACCOUNT.to_ascii_lowercase(),
        command: format!("\"{path}\""),
        restricted: true,
        privileges: vec![PRIVILEGE.into()],
    };
    let fault = |installed: Installed| installed.fault(|program| program == path);
    assert_eq!(fault(sound()), None);
    for (changed, expected) in [
        (
            Installed {
                own_process: false,
                ..sound()
            },
            "shares its process",
        ),
        (
            Installed {
                account: "LocalSystem".into(),
                ..sound()
            },
            "runs as another account",
        ),
        (
            Installed {
                restricted: false,
                ..sound()
            },
            "has no restricted SID",
        ),
        // Without a list the account keeps all of its privileges.
        (
            Installed {
                privileges: Vec::new(),
                ..sound()
            },
            "has other privileges",
        ),
        (
            Installed {
                privileges: vec![PRIVILEGE.into(), "SeImpersonatePrivilege".into()],
                ..sound()
            },
            "has other privileges",
        ),
    ] {
        assert_eq!(fault(changed), Some(expected));
    }
    for command in [
        path.to_owned(),
        format!("\"{path}\" extra"),
        format!("\"{path}"),
        r#""C:\other.exe""#.to_owned(),
        r#""""#.to_owned(),
        String::new(),
    ] {
        let changed = Installed { command, ..sound() };
        assert_eq!(fault(changed), Some("starts another program"));
    }
    assert_eq!(program(r"C:\helper.exe"), Some(r"C:\helper.exe"));
}

#[test]
fn the_pipes_are_the_attempts_and_open_to_the_helper_alone() {
    assert_eq!(
        pipe_names("00112233445566778899aabbccddeeff"),
        [
            r"\\.\pipe\MasterVPN-openconnect-00112233445566778899aabbccddeeff-control",
            r"\\.\pipe\MasterVPN-openconnect-00112233445566778899aabbccddeeff-packets",
        ]
    );
    // Protected, and nobody but LocalSystem and the account is named.
    assert_eq!(
        pipe_sddl(),
        format!("D:P(A;;GA;;;SY)(A;;0x12019f;;;{ACCOUNT_SID})")
    );
}

/// Fails at the step named, and writes down each one.
#[derive(Default)]
struct Fake {
    steps: Vec<&'static str>,
    fails: Option<&'static str>,
    /// The step at which the attempt is given up.
    given_up: Option<&'static str>,
    cancelled: bool,
    /// The service is still starting.
    pending: bool,
    started: bool,
    clients: Option<[u32; 2]>,
    current: Option<u32>,
    sent: Vec<Vec<u8>>,
}

const PROCESS: u32 = 4242;

impl Fake {
    fn step(&mut self, name: &'static str) -> io::Result<()> {
        self.steps.push(name);
        if self.given_up == Some(name) {
            self.cancelled = true;
            return Err(io::Error::other(GivenUp));
        }
        if self.fails != Some(name) {
            return Ok(());
        }
        Err(io::Error::other("refused"))
    }
}

impl Helper for Fake {
    fn await_start(&mut self) -> io::Result<()> {
        if self.pending && self.cancelled {
            return Err(io::Error::other(GivenUp));
        }
        Ok(())
    }
    fn started(&self) -> bool {
        self.started
    }
    fn stop_service(&mut self) -> io::Result<()> {
        self.step("stop")
    }
    fn check_service(&mut self) -> Result<(), Unfit> {
        self.step("check").map_err(|_| Unfit::Changed("is another"))
    }
    fn create_pipes(&mut self) -> io::Result<()> {
        self.step("pipes")
    }
    fn start_service(&mut self) -> io::Result<u32> {
        self.step("start")?;
        self.started = true;
        Ok(PROCESS)
    }
    fn check_program(&mut self) -> io::Result<()> {
        self.step("program")
    }
    fn confine(&mut self) -> io::Result<()> {
        self.step("job")
    }
    fn clients(&mut self) -> io::Result<[u32; 2]> {
        self.step("clients")?;
        Ok(self.clients.unwrap_or([PROCESS; 2]))
    }
    fn service_process(&mut self) -> io::Result<u32> {
        self.step("process")?;
        Ok(self.current.unwrap_or(PROCESS))
    }
    fn send(&mut self, message: &[u8]) -> io::Result<()> {
        self.step("send")?;
        self.sent.push(message.to_vec());
        Ok(())
    }
    fn wait_exit(&mut self, limit: Duration) {
        assert_eq!(limit, STOP_WAIT);
        self.steps.push("wait");
    }
    fn close(&mut self) {
        self.steps.push("close");
    }
}

const START_ORDER: [&str; 9] = [
    "stop", "check", "pipes", "start", "program", "job", "clients", "process", "send",
];

#[test]
fn the_helper_hears_its_message_last_and_no_failure_leaves_it_running() {
    let mut sound = Fake::default();
    start(&mut sound, b"message").unwrap();
    assert_eq!(sound.steps, START_ORDER);
    assert_eq!(sound.sent, [b"message"]);

    for (at, step) in START_ORDER.into_iter().enumerate() {
        let mut fake = Fake {
            fails: Some(step),
            ..Fake::default()
        };
        let error = start(&mut fake, b"message").unwrap_err();
        assert_eq!(fake.steps[..=at], START_ORDER[..=at]);
        assert_eq!(fake.steps[at + 1..], ["close", "stop"], "{step}");
        assert!(fake.sent.is_empty(), "{step}");
        let expected = if step == "check" {
            FailureCode::UnsupportedConfiguration
        } else {
            FailureCode::EngineFailed
        };
        assert_eq!(error.failure(), expected, "{step}");
    }
}

#[test]
fn an_attempt_given_up_leaves_only_anothers_pending_start_alone() {
    // It waits for that start before it does anything of its own.
    let mut waiting = Fake {
        cancelled: true,
        pending: true,
        ..Fake::default()
    };
    let error = start(&mut waiting, b"message").unwrap_err();
    assert!(matches!(error, NotStarted::GivenUp));
    assert_eq!(error.failure(), FailureCode::ControllerStopped);
    assert_eq!(waiting.steps, ["close"]);

    // Up to "start" the pending start is another's, which came first. After it
    // the service was started for this attempt.
    for (at, pending, cleanup) in [
        (3, true, &["close"][..]),
        (3, false, &["close", "stop"]),
        (6, true, &["close", "stop"]),
        (6, false, &["close", "stop"]),
    ] {
        let mut fake = Fake {
            given_up: Some(START_ORDER[at]),
            pending,
            ..Fake::default()
        };
        let error = start(&mut fake, b"message").unwrap_err();
        assert!(matches!(error, NotStarted::GivenUp));
        assert_eq!(fake.steps[..=at], START_ORDER[..=at]);
        assert_eq!(fake.steps[at + 1..], *cleanup, "{at} {pending}");
        assert!(fake.sent.is_empty());
    }

    let mut own = Fake {
        cancelled: true,
        pending: true,
        started: true,
        ..Fake::default()
    };
    end(&mut own).unwrap();
    assert_eq!(own.steps, ["send", "wait", "close", "stop"]);
}

#[test]
fn another_program_at_a_pipe_never_gets_the_message() {
    for (clients, current) in [
        (Some([7, PROCESS]), None),
        (Some([PROCESS, 7]), None),
        (Some([7, 7]), None),
        (None, Some(7)),
    ] {
        let mut fake = Fake {
            clients,
            current,
            ..Fake::default()
        };
        assert!(matches!(
            start(&mut fake, b"message"),
            Err(NotStarted::Stranger)
        ));
        assert!(fake.sent.is_empty());
        assert_eq!(fake.steps[fake.steps.len() - 2..], ["close", "stop"]);
    }
}

#[test]
fn an_end_asks_first_then_kills_and_sees_the_service_stopped() {
    let mut fake = Fake::default();
    end(&mut fake).unwrap();
    assert_eq!(fake.steps, ["send", "wait", "close", "stop"]);
    assert_eq!(fake.sent, [STOP]);
    // A helper that is gone already is not waited for.
    let mut gone = Fake {
        fails: Some("send"),
        ..Fake::default()
    };
    end(&mut gone).unwrap();
    assert_eq!(gone.steps, ["send", "close", "stop"]);
    // One that stays is reported.
    let mut stays = Fake {
        fails: Some("stop"),
        ..Fake::default()
    };
    assert!(end(&mut stays).is_err());
}
