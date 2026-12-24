use super::*;
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
};

const USER: &[u8] = &[
    1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xE9, 3, 0, 0,
];
const FULL: u32 = 0x001F_01FF;
const READ: u32 = 0x0012_00A9;
const INHERIT_ONLY: u8 = 0x0B;

fn entry(kind: u8, flags: u8, rights: u32, who: &[u8]) -> Vec<u8> {
    let mut entry = vec![kind, flags];
    entry.extend((8 + who.len() as u16).to_le_bytes());
    entry.extend(rights.to_le_bytes());
    entry.extend(who);
    entry
}

/// A self-relative security descriptor, as `GetKernelObjectSecurity` writes it.
fn descriptor(owner: &[u8], entries: Option<&[Vec<u8>]>) -> Vec<u8> {
    let mut bytes = vec![1, 0];
    bytes.extend(if entries.is_some() { 0x8004u16 } else { 0x8000 }.to_le_bytes());
    bytes.extend(20u32.to_le_bytes());
    bytes.extend([0; 8]);
    let dacl = if entries.is_some() {
        20 + owner.len() as u32
    } else {
        0
    };
    bytes.extend(dacl.to_le_bytes());
    bytes.extend(owner);
    if let Some(entries) = entries {
        let size = 8 + entries.iter().map(Vec::len).sum::<usize>();
        bytes.extend([2, 0]);
        bytes.extend((size as u16).to_le_bytes());
        bytes.extend((entries.len() as u16).to_le_bytes());
        bytes.extend([0, 0]);
        bytes.extend(entries.concat());
    }
    bytes
}

fn closed_list() -> Vec<Vec<u8>> {
    vec![
        entry(0, 3, FULL, LOCAL_SYSTEM),
        entry(0, 3, FULL, ADMINISTRATORS),
    ]
}

/// The closed list and one more entry.
fn also(more: Vec<u8>) -> Vec<Vec<u8>> {
    let mut entries = closed_list();
    entries.push(more);
    entries
}

fn file(descriptor: Vec<u8>) -> Description {
    Description {
        directory: false,
        reparse_point: false,
        links: 1,
        descriptor,
    }
}

fn directory(descriptor: Vec<u8>) -> Description {
    Description {
        directory: true,
        ..file(descriptor)
    }
}

fn closed() -> Vec<u8> {
    descriptor(ADMINISTRATORS, Some(&closed_list()))
}

/// Owned by the service, and a user may change it.
fn loosened() -> Vec<u8> {
    descriptor(ADMINISTRATORS, Some(&also(entry(0, 3, FULL, USER))))
}

/// As the lab planted it: the user's, and nobody else on the list.
fn locked() -> Vec<u8> {
    descriptor(USER, Some(&[entry(0, 3, FULL, USER)]))
}

#[test]
fn only_a_plain_object_of_the_services_that_nobody_else_may_change_is_trusted() {
    let judged = |descriptor| standing(&file(descriptor));
    for owner in [LOCAL_SYSTEM, ADMINISTRATORS] {
        assert_eq!(
            judged(descriptor(owner, Some(&closed_list()))),
            Standing::Ours
        );
        // Not even the service is on the list; it still is the owner's.
        assert_eq!(judged(descriptor(owner, Some(&[]))), Standing::Ours);
        assert_eq!(judged(descriptor(owner, None)), Standing::Loosened);
    }
    for (more, expected) in [
        (entry(0, 0, READ, USER), Standing::Ours),
        (entry(1, 0, FULL, USER), Standing::Ours),
        (entry(0, INHERIT_ONLY, FULL, USER), Standing::Loosened),
        // Conditional and object entries.
        (entry(9, 0, READ, USER), Standing::Loosened),
        (entry(5, 0, READ, USER), Standing::Loosened),
    ] {
        assert_eq!(
            judged(descriptor(LOCAL_SYSTEM, Some(&also(more.clone())))),
            expected,
            "{more:?}"
        );
    }
    for right in [
        0x2,
        0x4,
        0x10,
        0x40,
        0x100,
        0x1_0000,
        0x4_0000,
        0x8_0000,
        0x1000_0000,
        0x4000_0000,
    ] {
        assert_eq!(
            judged(descriptor(
                LOCAL_SYSTEM,
                Some(&also(entry(0, 0, right, USER)))
            )),
            Standing::Loosened,
            "{right:#x}"
        );
    }
    assert_eq!(
        judged(descriptor(USER, Some(&closed_list()))),
        Standing::Foreign
    );
    assert_eq!(judged(locked()), Standing::Foreign);
}

#[test]
fn links_are_foreign_whoever_owns_them() {
    let link = |object| Description {
        reparse_point: true,
        ..object
    };
    assert_eq!(standing(&link(directory(closed()))), Standing::Foreign);
    assert_eq!(standing(&link(file(closed()))), Standing::Foreign);
    let two_names = Description {
        links: 2,
        ..file(closed())
    };
    assert_eq!(standing(&two_names), Standing::Foreign);
}

#[test]
fn a_descriptor_cut_short_anywhere_is_never_trusted() {
    let whole = closed();
    assert_eq!(standing(&file(whole.clone())), Standing::Ours);
    for length in 0..whole.len() {
        assert_ne!(
            standing(&file(whole[..length].to_vec())),
            Standing::Ours,
            "{length}"
        );
    }
}

#[test]
fn a_loosened_lockdown_setting_is_kept_and_other_files_are_not() {
    assert!(kept(Place::LockdownSetting, &file(loosened())));
    assert!(!kept(Place::LockdownSetting, &directory(loosened())));
    assert!(!kept(Place::LockdownSetting, &file(locked())));
    assert!(!kept(Place::Inside, &file(loosened())));
    assert!(!kept(Place::Inside, &directory(loosened())));
    // Everything in it is judged too.
    assert!(kept(Place::Store, &directory(loosened())));
    // A file where the directory belongs, whoever's it is.
    assert!(!kept(Place::Store, &file(closed())));
    assert!(!kept(Place::Store, &directory(locked())));
}

struct Node {
    description: Description,
    text: &'static str,
    /// Another program holds it open and lets nobody rename it.
    held: bool,
}

/// A file system in memory. Objects keep their identity when renamed, and
/// opened ones are named by it.
#[derive(Default)]
struct Disk {
    paths: RefCell<BTreeMap<PathBuf, usize>>,
    nodes: RefCell<Vec<Node>>,
    calls: Cell<usize>,
    /// The call that fails, counted from 0.
    fails: Option<usize>,
    /// Puts something else at a path right after it was judged.
    swap: RefCell<Option<(PathBuf, Node)>>,
    /// Somebody plants a directory whenever the store's path is free.
    replanted: bool,
}

fn store() -> PathBuf {
    PathBuf::from("/data/MasterVPN")
}

fn plain(description: Description, text: &'static str) -> Node {
    Node {
        description,
        text,
        held: false,
    }
}

impl Disk {
    fn with(objects: impl IntoIterator<Item = (&'static str, Description, &'static str)>) -> Self {
        let disk = Self::default();
        for (name, description, text) in objects {
            disk.put(&store().join(name), plain(description, text));
        }
        disk
    }

    fn put(&self, path: &Path, node: Node) {
        self.nodes.borrow_mut().push(node);
        // `join("")` leaves a separator behind.
        let path: PathBuf = path.components().collect();
        self.paths
            .borrow_mut()
            .insert(path, self.nodes.borrow().len() - 1);
    }

    fn call(&self) -> io::Result<()> {
        let number = self.calls.replace(self.calls.get() + 1);
        if self.fails == Some(number) {
            return Err(io::Error::other("injected"));
        }
        Ok(())
    }

    fn texts(&self, under: &Path) -> Vec<(String, &'static str)> {
        self.paths
            .borrow()
            .iter()
            .filter_map(|(path, node)| {
                let name = path.strip_prefix(under).ok()?.to_str()?.to_owned();
                let text = self.nodes.borrow()[*node].text;
                (!text.is_empty()).then_some((name, text))
            })
            .collect()
    }

    fn all_texts(&self) -> Vec<&'static str> {
        let mut texts: Vec<_> = self
            .texts(Path::new("/"))
            .into_iter()
            .map(|(_, text)| text)
            .collect();
        texts.sort_unstable();
        texts
    }

    /// Everything at or in the store is closed to others.
    fn is_ours(&self) -> bool {
        self.paths.borrow().contains_key(&store())
            && self
                .paths
                .borrow()
                .iter()
                .filter(|(path, _)| path.starts_with(store()))
                .all(|(_, node)| {
                    standing(&self.nodes.borrow()[*node].description) == Standing::Ours
                })
    }
}

fn already_exists() -> io::Error {
    io::ErrorKind::AlreadyExists.into()
}

impl Files for Disk {
    type Object = usize;

    fn create(&self, path: &Path) -> io::Result<()> {
        self.call()?;
        if self.replanted && path == store() && !self.paths.borrow().contains_key(path) {
            self.put(path, plain(directory(locked()), ""));
        }
        if self.paths.borrow().contains_key(path) {
            return Err(already_exists());
        }
        self.put(path, plain(directory(closed()), ""));
        Ok(())
    }

    fn open(&self, path: &Path, purpose: Purpose) -> io::Result<usize> {
        self.call()?;
        let node = *self
            .paths
            .borrow()
            .get(path)
            .ok_or(io::ErrorKind::NotFound)?;
        if purpose == Purpose::Move && self.nodes.borrow()[node].held {
            return Err(io::Error::other("held open"));
        }
        let swap = self.swap.borrow_mut().take_if(|(at, _)| at == path);
        if let Some((_, other)) = swap {
            self.put(path, other);
        }
        Ok(node)
    }

    fn describe(&self, object: &usize) -> io::Result<Description> {
        self.call()?;
        let found = &self.nodes.borrow()[*object].description;
        Ok(Description {
            descriptor: found.descriptor.clone(),
            ..*found
        })
    }

    fn close_to_others(&self, object: &usize, _directory: bool) -> io::Result<()> {
        self.call()?;
        let node = &mut self.nodes.borrow_mut()[*object];
        assert_ne!(
            standing(&node.description),
            Standing::Foreign,
            "changed something foreign"
        );
        node.description.descriptor = closed();
        Ok(())
    }

    fn rename(&self, object: &usize, to: &Path) -> io::Result<()> {
        self.call()?;
        let from = self
            .paths
            .borrow()
            .iter()
            .find(|(_, node)| *node == object)
            .map(|(path, _)| path.clone())
            .ok_or(io::ErrorKind::NotFound)?;
        let mut paths = self.paths.borrow_mut();
        if paths.contains_key(to) {
            return Err(already_exists());
        }
        let moving: Vec<_> = paths
            .keys()
            .filter(|path| path.starts_with(&from))
            .cloned()
            .collect();
        for path in moving {
            let node = paths.remove(&path).unwrap();
            let inside = path.strip_prefix(&from).unwrap();
            paths.insert(to.join(inside).components().collect(), node);
        }
        Ok(())
    }

    fn names(&self, directory: &Path) -> io::Result<Vec<OsString>> {
        self.call()?;
        Ok(self
            .paths
            .borrow()
            .keys()
            .filter(|path| path.parent() == Some(directory))
            .filter_map(|path| path.file_name().map(OsStr::to_owned))
            .collect())
    }

    fn remove_empty(&self, directory: &Path) -> io::Result<()> {
        self.paths.borrow_mut().remove(directory);
        Ok(())
    }
}

fn taken_over(disk: &Disk) -> io::Result<Vec<PathBuf>> {
    let mut moved = Vec::new();
    take_over(disk, &store(), &mut moved).map(|()| moved)
}

/// What an ordinary user can plant before the service ever ran.
fn planted() -> Disk {
    Disk::with([
        ("", directory(locked()), ""),
        ("lockdown.json", file(locked()), "planted setting"),
        ("ras", directory(locked()), ""),
        ("ras/session.pbk", file(locked()), "planted phonebook"),
    ])
}

/// Finding: an administrator took over the top directory alone.
fn accepted_with_planted_children() -> Disk {
    Disk::with([
        ("", directory(closed()), ""),
        ("lockdown.json", file(locked()), "planted setting"),
        ("ras", directory(locked()), ""),
        ("ras/session.pbk", file(locked()), "planted phonebook"),
        ("service.log", file(closed()), "our log"),
    ])
}

fn used() -> Disk {
    Disk::with([
        ("", directory(closed()), ""),
        ("lockdown.json", file(closed()), "our setting"),
        ("ras", directory(closed()), ""),
        ("ras/session.pbk", file(closed()), "our phonebook"),
        ("service.log", file(closed()), "our log"),
    ])
}

#[test]
fn a_first_start_creates_the_directory_and_later_ones_leave_it() {
    let disk = Disk::default();
    assert!(taken_over(&disk).unwrap().is_empty());
    assert!(disk.is_ours());
    let disk = used();
    let before = disk.texts(Path::new("/"));
    assert!(taken_over(&disk).unwrap().is_empty());
    assert_eq!(disk.texts(Path::new("/")), before);
}

#[test]
fn an_empty_locked_directory_is_moved_into_one_only_administrators_enter() {
    let disk = Disk::with([("", directory(locked()), "")]);
    let moved = taken_over(&disk).unwrap();
    assert!(disk.is_ours());
    let [aside] = &moved[..] else {
        panic!("{moved:?}")
    };
    assert_eq!(aside.file_name(), store().file_name());
    let folder = aside.parent().unwrap();
    assert_eq!(folder.parent(), store().parent());
    let paths = disk.paths.borrow();
    let nodes = disk.nodes.borrow();
    assert_eq!(standing(&nodes[paths[folder]].description), Standing::Ours);
    // The object itself is as it was.
    assert_eq!(nodes[paths[aside]].description.descriptor, locked());
}

#[test]
fn nothing_of_a_planted_store_is_kept() {
    let files_and_links = [
        file(locked()),
        file(closed()),
        Description {
            reparse_point: true,
            ..directory(closed())
        },
    ];
    for object in files_and_links {
        let disk = Disk::with([("", object, "planted")]);
        assert_eq!(taken_over(&disk).unwrap().len(), 1);
        assert!(disk.is_ours() && disk.texts(&store()).is_empty());
    }
    let disk = planted();
    assert_eq!(taken_over(&disk).unwrap().len(), 1);
    assert!(disk.is_ours() && disk.texts(&store()).is_empty());
    assert_eq!(disk.all_texts(), ["planted phonebook", "planted setting"]);
}

#[test]
fn foreign_children_leave_an_accepted_store_and_ours_stay() {
    let disk = accepted_with_planted_children();
    assert_eq!(taken_over(&disk).unwrap().len(), 2);
    assert!(disk.is_ours());
    assert_eq!(
        disk.texts(&store()),
        [("service.log".to_owned(), "our log")]
    );
}

#[test]
fn a_foreign_phonebook_deep_inside_is_found() {
    let disk = Disk::with([
        ("", directory(closed()), ""),
        ("ras", directory(closed()), ""),
        ("ras/session.pbk", file(locked()), "planted"),
    ]);
    let moved = taken_over(&disk).unwrap();
    assert_eq!(moved.len(), 1);
    assert!(moved[0].ends_with("session.pbk"));
    assert!(disk.is_ours());
}

/// An administrator let a user in: traffic must not open for it.
#[test]
fn a_loosened_store_keeps_its_lockdown_setting() {
    let disk = Disk::with([
        ("", directory(loosened()), ""),
        ("Lockdown.json", file(loosened()), "our setting"),
        ("session.json", file(loosened()), "perhaps changed"),
    ]);
    assert_eq!(taken_over(&disk).unwrap().len(), 1);
    assert!(disk.is_ours());
    assert_eq!(
        disk.texts(&store()),
        [("Lockdown.json".to_owned(), "our setting")]
    );
}

/// What an ordinary user can add to a closed store is nothing; whatever they
/// plant beside it or before it, the service's own setting is never moved.
#[test]
fn our_setting_is_never_moved() {
    for foreign in [
        directory(locked()),
        file(locked()),
        Description {
            links: 2,
            ..file(closed())
        },
        Description {
            reparse_point: true,
            ..directory(locked())
        },
    ] {
        let disk = used();
        disk.put(&store().join("planted"), plain(foreign, "planted"));
        disk.put(
            Path::new("/data/MasterVPN.untrusted-x"),
            plain(directory(locked()), ""),
        );
        taken_over(&disk).unwrap();
        let kept = disk.texts(&store());
        assert!(kept.contains(&("lockdown.json".to_owned(), "our setting")));
        assert_eq!(kept.len(), 3);
    }
}

/// A failure at any call leaves nothing lost, and the next start finishes.
#[test]
fn a_failure_at_every_step_loses_nothing_and_the_next_start_finishes() {
    for make in [planted, accepted_with_planted_children, used] {
        let texts = make().all_texts();
        let ours: Vec<_> = {
            let disk = make();
            taken_over(&disk).unwrap();
            disk.texts(&store())
        };
        let mut failures = 0;
        for call in 0.. {
            let mut disk = make();
            disk.fails = Some(call);
            if taken_over(&disk).is_ok() {
                break;
            }
            failures += 1;
            assert_eq!(disk.all_texts(), texts, "call {call}");
            // Nothing is left over from a move that did not happen.
            let empty = disk.paths.borrow().keys().any(|folder| {
                folder.to_string_lossy().contains("untrusted-")
                    && folder.parent() == store().parent()
                    && !disk
                        .paths
                        .borrow()
                        .keys()
                        .any(|path| path.parent() == Some(folder))
            });
            assert!(!empty, "call {call}");
            disk.fails = None;
            taken_over(&disk).unwrap();
            assert!(disk.is_ours(), "call {call}");
            assert_eq!(disk.texts(&store()), ours, "call {call}");
            assert_eq!(disk.all_texts(), texts, "call {call}");
        }
        assert!(failures > 5, "{failures}");
    }
}

#[test]
fn a_swap_between_the_judgement_and_the_move_moves_nothing_of_ours() {
    let disk = Disk::with([("", directory(locked()), "")]);
    disk.swap
        .replace(Some((store(), plain(directory(closed()), "ours"))));
    assert!(taken_over(&disk).unwrap().is_empty());
    assert_eq!(disk.texts(&store()), [(String::new(), "ours")]);
}

#[test]
fn a_store_that_keeps_being_replaced_or_is_held_open_is_an_error() {
    let disk = Disk {
        replanted: true,
        ..Disk::default()
    };
    let error = taken_over(&disk).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

    let disk = planted();
    disk.nodes.borrow_mut()[0].held = true;
    assert!(taken_over(&disk).is_err());
    assert_eq!(disk.texts(&store()).len(), 2);
}

/// Our own files are open in other programs all the time.
#[test]
fn an_open_file_of_ours_does_not_stop_a_start() {
    let disk = used();
    for node in disk.nodes.borrow_mut().iter_mut() {
        node.held = true;
    }
    assert!(taken_over(&disk).unwrap().is_empty());
}

fn inspected(disk: &Disk) -> (Remains, usize) {
    let mut moved = Vec::new();
    let remains = inspect(disk, &store(), &mut moved);
    (remains, moved.len())
}

#[test]
fn restore_answers_for_every_state_of_the_store() {
    let (remains, moved) = inspected(&Disk::default());
    assert!(matches!(remains, Remains::Nothing(Ok(()))) && moved == 0);

    let disk = used();
    let (remains, moved) = inspected(&disk);
    assert!(matches!(remains, Remains::Ours(Ok(()))) && moved == 0);
    assert_eq!(disk.texts(&store()).len(), 3);

    // Its access list lets nobody in, not even the service.
    let shut = descriptor(LOCAL_SYSTEM, Some(&[]));
    let disk = Disk::with([
        ("", directory(shut.clone()), ""),
        ("lockdown.json", file(shut), "our setting"),
    ]);
    let (remains, moved) = inspected(&disk);
    assert!(matches!(remains, Remains::Ours(Ok(()))) && moved == 0);
    assert!(disk.is_ours());

    let junction = Description {
        reparse_point: true,
        ..directory(locked())
    };
    for disk in [
        planted(),
        Disk::with([("", file(locked()), "a file")]),
        Disk::with([("", junction, "a junction")]),
    ] {
        let (remains, moved) = inspected(&disk);
        assert!(matches!(remains, Remains::Nothing(Ok(()))) && moved == 1);
        assert!(!disk.paths.borrow().contains_key(&store()));
    }

    let disk = accepted_with_planted_children();
    let (remains, moved) = inspected(&disk);
    assert!(matches!(remains, Remains::Ours(Ok(()))) && moved == 2);

    // Held open: reported, and nothing in it is anybody's business.
    let disk = planted();
    disk.nodes.borrow_mut()[0].held = true;
    let (remains, _) = inspected(&disk);
    assert!(matches!(remains, Remains::Nothing(Err(_))));
    let disk = accepted_with_planted_children();
    disk.nodes.borrow_mut()[1].held = true;
    let (remains, _) = inspected(&disk);
    assert!(matches!(remains, Remains::Ours(Err(_))));
}

#[test]
fn restore_runs_every_step_and_names_those_that_failed() {
    let ran = Cell::new(0);
    let step = |name, works: bool| -> Step<'_> {
        let ran = &ran;
        (
            name,
            Box::new(move || {
                ran.set(ran.get() + 1);
                if works {
                    Ok(())
                } else {
                    Err(io::Error::other("refused"))
                }
            }),
        )
    };
    let error = run_all(vec![
        step("first", false),
        step("second", true),
        step("third", false),
    ])
    .unwrap_err();
    assert_eq!(ran.get(), 3);
    assert_eq!(error.to_string(), "first: refused; third: refused");
    run_all(vec![step("only", true)]).unwrap();
}
