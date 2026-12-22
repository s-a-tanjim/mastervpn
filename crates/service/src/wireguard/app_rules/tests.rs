use super::*;
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    path::Path,
    rc::Rc,
};

/// Slices by identity, each with the program on it.
#[derive(Clone, Default)]
struct Fake {
    current: Rc<Cell<Option<u64>>>,
    programs: Rc<RefCell<HashMap<u64, u32>>>,
    refuses: Rc<Cell<bool>>,
}

const PROGRAM: u32 = 7;

impl Host for Fake {
    type Slice = u64;
    fn load(&self, _: u32) -> io::Result<(OwnedFd, u32)> {
        Ok((fs::File::open("/dev/null")?.into(), PROGRAM))
    }
    fn slice(&self, _: u32, _: AppMode) -> io::Result<(u64, u64)> {
        let id = self.current.get().ok_or(io::ErrorKind::NotFound)?;
        Ok((id, id))
    }
    fn attach(&self, slice: &u64, _: &OwnedFd) -> io::Result<()> {
        if self.refuses.get() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.programs.borrow_mut().insert(*slice, PROGRAM);
        Ok(())
    }
    fn detach(&self, slice: &u64) -> io::Result<()> {
        self.programs.borrow_mut().remove(slice);
        Ok(())
    }
    fn attached(&self, slice: &u64) -> io::Result<Vec<u32>> {
        Ok(self
            .programs
            .borrow()
            .get(slice)
            .copied()
            .into_iter()
            .collect())
    }
}

fn held(host: &Fake) -> Active<Fake> {
    let rules = AppRules::new(AppMode::TunnelOnly, 1000, &[]).unwrap();
    let mut active = Active::new(host.clone(), rules).unwrap();
    active.hold();
    active
}

#[test]
fn follows_a_slice_that_is_made_anew() {
    let host = Fake::default();
    host.current.set(Some(1));
    let mut active = held(&host);
    assert!(active.attached());

    // Reported from the moment it changes, not from the next check.
    host.current.set(Some(2));
    assert!(!active.attached());
    active.hold();
    assert!(active.attached());
    assert_eq!(host.programs.borrow().get(&2), Some(&PROGRAM));

    host.current.set(None);
    assert!(!active.attached());
    active.hold();
    assert!(!active.attached());
    host.current.set(Some(3));
    active.hold();
    assert!(active.attached());
}

#[test]
fn replaces_what_is_attached_and_reports_what_it_cannot() {
    let host = Fake::default();
    host.current.set(Some(1));
    host.programs.borrow_mut().insert(1, 99);
    let mut active = held(&host);
    assert_eq!(host.programs.borrow()[&1], PROGRAM);
    host.programs.borrow_mut().remove(&1);
    host.refuses.set(true);
    active.hold();
    assert!(!active.attached());
}

#[test]
fn the_program_sets_one_mark_and_allows_the_socket() {
    let code = program(0x6e00_0001);
    let bytes: Vec<u8> = code
        .iter()
        .flat_map(|instruction| {
            let mut bytes = vec![instruction.code, instruction.registers];
            bytes.extend(instruction.offset.to_le_bytes());
            bytes.extend(instruction.value.to_le_bytes());
            bytes
        })
        .collect();
    assert_eq!(
        bytes,
        [
            0xb4, 2, 0, 0, 1, 0, 0, 0x6e, 0x63, 0x21, 16, 0, 0, 0, 0, 0, 0xb7, 0, 0, 0, 1, 0, 0, 0,
            0x95, 0, 0, 0, 0, 0, 0, 0,
        ]
    );
    // What the kernel reads: `struct bpf_insn` and the parts of `union bpf_attr`.
    assert_eq!(size_of::<Instruction>(), 8);
    assert_eq!(std::mem::offset_of!(Load, attach_type), 68);
    assert_eq!(size_of::<Load>(), 72);
    assert_eq!(std::mem::offset_of!(Query, programs), 16);
    assert_eq!(size_of::<Attach>(), 16);
}

#[test]
fn a_directory_is_reached_without_links_and_only_its_owner_counts() {
    let root = std::env::temp_dir().join(format!("mastervpn-slices-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(root.join("a/b")).unwrap();
    std::os::unix::fs::symlink(root.join("a"), root.join("link")).unwrap();
    let text = root.to_str().unwrap();
    let directory = open_below(text, &["a", "b"]).unwrap();
    // SAFETY: reads this process's user.
    let user = unsafe { libc::geteuid() };
    assert_eq!(
        owned_by(&directory, user).unwrap(),
        fs::metadata(root.join("a/b")).unwrap().ino()
    );
    assert!(owned_by(&directory, user + 1).is_err());
    assert!(open_below(text, &["link", "b"]).is_err());
    assert!(open_below(text, &["a", "missing"]).is_err());
    // Not a cgroup, whatever its name.
    assert!(on_cgroup2(&directory).is_err());
    fs::remove_dir_all(&root).unwrap();
    assert!(!Path::new(text).exists());
}

#[test]
fn nobody_sets_apps_apart_where_the_probe_failed() {
    assert_eq!(
        request(AppMode::Direct, 1000, &[]),
        Err(Refused::Unsupported)
    );
    assert_eq!(ensure(1000), Err(Refused::Unsupported));
    assert_eq!(status(), None);
}

/// Run by the next test and by `scripts/linux/app-rules-smoke.py`, as root.
#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn the_kernel_loads_the_program() {
    Kernel.load(AppMode::Direct.mark()).unwrap();
}

#[tokio::test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
async fn a_helper_cannot_load_the_program() {
    let program = std::env::current_exe().unwrap();
    let arguments = [
        "--ignored",
        "--exact",
        "--nocapture",
        "wireguard::app_rules::tests::the_kernel_loads_the_program",
    ];
    // The same process with and without what every helper starts under.
    let free = tokio::process::Command::new(&program)
        .args(arguments)
        .output()
        .await
        .unwrap();
    assert!(free.status.success());
    let helper =
        crate::wireguard::process::command(&program, crate::wireguard::process::Role::Daemon)
            .args(arguments)
            .output()
            .await
            .unwrap();
    assert!(!helper.status.success());
    let said = String::from_utf8_lossy(&helper.stderr).into_owned()
        + &String::from_utf8_lossy(&helper.stdout);
    assert!(said.contains("PermissionDenied"), "{said}");
    the_kernel_loads_the_program();
}
