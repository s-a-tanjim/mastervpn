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
/// Inherited by files and directories inside, and nothing on the object itself.
const INHERITED_INSIDE: u8 = 0x0B;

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
        (entry(0, INHERITED_INSIDE, FULL, USER), Standing::Loosened),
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

fn junction() -> Description {
    Description {
        reparse_point: true,
        ..directory(closed())
    }
}

#[test]
fn what_becomes_of_each_object_in_the_store() {
    use Fate::{Keep, MoveAside, Renew};
    use Place::{Inside, LearnedRoutes, LockdownSetting};
    let hard_link = || Description {
        links: 2,
        ..file(closed())
    };
    for (object, setting, routes, other) in [
        (file(closed()), Keep, Keep, Keep),
        (directory(closed()), Keep, Keep, Keep),
        (file(loosened()), Renew, Renew, MoveAside),
        (directory(loosened()), MoveAside, MoveAside, MoveAside),
        // The routes count whoever owns the file.
        (file(locked()), MoveAside, Renew, MoveAside),
        (directory(locked()), MoveAside, MoveAside, MoveAside),
        (hard_link(), MoveAside, MoveAside, MoveAside),
        (junction(), MoveAside, MoveAside, MoveAside),
    ] {
        assert_eq!(fate(LockdownSetting, &object), setting);
        assert_eq!(fate(LearnedRoutes, &object), routes);
        assert_eq!(fate(Inside, &object), other);
    }
}

#[test]
fn what_becomes_of_the_store_before_and_after_it_is_known() {
    use StoreFate::{Keep, Replace};
    let nothing = Replace(&[]);
    for (object, known) in [
        (directory(closed()), Keep),
        (
            directory(loosened()),
            Replace(&["lockdown.json", LEARNED_ROUTES]),
        ),
        (directory(locked()), Replace(&[LEARNED_ROUTES])),
        // A file where the directory belongs, whoever's it is, and a link.
        (file(closed()), nothing),
        (file(locked()), nothing),
        (junction(), nothing),
    ] {
        assert_eq!(store_fate(true, &object), known);
        // Before the first start, and after an upgrade from a release that
        // remembered nothing: not even a closed one, which whoever closed it
        // may still hold open.
        assert_eq!(store_fate(false, &object), nothing);
    }
}

#[test]
fn the_names_with_a_place_of_their_own_are_found_in_any_case_at_the_top_alone() {
    let store = store();
    let place = |directory: &Path, name: &str| Place::of(directory, &store, name.as_ref());
    assert_eq!(place(&store, "Lockdown.JSON"), Place::LockdownSetting);
    assert_eq!(place(&store, "Learned-Routes"), Place::LearnedRoutes);
    assert_eq!(place(&store, "session.json"), Place::Inside);
    assert_eq!(place(&store.join("ras"), "lockdown.json"), Place::Inside);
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
    /// The directories whose entries were asked for.
    listed: RefCell<Vec<PathBuf>>,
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

    fn read(&self, object: &usize, limit: u64) -> io::Result<Vec<u8>> {
        self.call()?;
        let nodes = self.nodes.borrow();
        assert!(!nodes[*object].description.reparse_point);
        let text = nodes[*object].text.as_bytes();
        Ok(text[..text.len().min(limit as usize)].to_vec())
    }

    fn replace(&self, path: &Path, content: &[u8]) -> io::Result<()> {
        self.call()?;
        let holder = self.paths.borrow()[&store()];
        let holder = standing(&self.nodes.borrow()[holder].description);
        assert_eq!(holder, Standing::Ours, "wrote into a foreign directory");
        let text = String::from_utf8(content.to_vec()).unwrap().leak();
        self.put(path, plain(file(closed()), text));
        Ok(())
    }

    fn names(&self, directory: &Path) -> io::Result<Vec<OsString>> {
        self.call()?;
        self.listed.borrow_mut().push(directory.to_owned());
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

/// A start after the service has had a directory of its own.
fn taken_over(disk: &Disk) -> io::Result<Vec<PathBuf>> {
    start(disk, true)
}

fn start(disk: &Disk, known: bool) -> io::Result<Vec<PathBuf>> {
    let mut moved = Vec::new();
    take_over(disk, known, &store(), &mut moved).map(|()| moved)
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
    assert!(start(&disk, false).unwrap().is_empty());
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
    for known in [false, true] {
        for object in [file(locked()), file(closed()), junction()] {
            let disk = Disk::with([("", object, "planted")]);
            assert_eq!(start(&disk, known).unwrap().len(), 1);
            assert!(disk.is_ours() && disk.texts(&store()).is_empty());
        }
        let disk = planted();
        assert_eq!(start(&disk, known).unwrap().len(), 1);
        assert!(disk.is_ours() && disk.texts(&store()).is_empty());
        assert_eq!(disk.all_texts(), ["planted phonebook", "planted setting"]);
        // Moved as a whole, however much is in it.
        assert!(disk.listed.borrow().is_empty());
    }
}

/// An administrator's directory that a user may rename, with files they may
/// write; or one they could close as well, and hold open.
#[test]
fn before_the_first_start_an_administrators_directory_counts_for_nothing() {
    for access in [loosened, closed] {
        let disk = Disk::with([
            ("", directory(access()), ""),
            ("lockdown.json", file(access()), "planted setting"),
            ("learned-routes", file(access()), "planted routes"),
        ]);
        let moved = start(&disk, false).unwrap();
        assert_eq!(moved.len(), 1);
        assert!(disk.is_ours() && disk.texts(&store()).is_empty());
        assert_eq!(disk.texts(&moved[0]).len(), 2);
    }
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

/// Finding: an administrator let a user in, who still has the old objects open.
fn let_in() -> Disk {
    Disk::with([
        ("", directory(loosened()), ""),
        ("lockdown.json", file(loosened()), "our setting"),
        ("learned-routes", file(locked()), "our routes"),
        ("session.json", file(loosened()), "perhaps changed"),
    ])
}

#[test]
fn a_loosened_store_becomes_a_new_one_with_the_setting_and_the_routes() {
    let disk = let_in();
    let old = disk.paths.borrow().clone();
    let moved = taken_over(&disk).unwrap();
    assert_eq!(moved.len(), 1);
    assert!(disk.is_ours());
    let kept = disk.texts(&store());
    assert_eq!(
        kept,
        [
            ("learned-routes".to_owned(), "our routes"),
            ("lockdown.json".to_owned(), "our setting"),
        ]
    );
    // What the old objects are changed to through open handles, nobody reads.
    for node in old.values() {
        disk.nodes.borrow_mut()[*node].text = "changed later";
    }
    assert!(taken_over(&disk).unwrap().is_empty());
    assert_eq!(disk.texts(&store()), kept);
}

/// The store's own access list is as it should be; the files' are not.
#[test]
fn a_loosened_file_that_counts_becomes_a_new_one() {
    let disk = Disk::with([
        ("", directory(closed()), ""),
        ("Lockdown.json", file(loosened()), "our setting"),
        ("learned-routes", file(loosened()), "our routes"),
    ]);
    let old = disk.paths.borrow().clone();
    assert!(taken_over(&disk).unwrap().is_empty());
    for path in [
        store().join("Lockdown.json"),
        store().join("learned-routes"),
    ] {
        let new = disk.paths.borrow()[&path];
        assert_ne!(new, old[&path]);
        disk.nodes.borrow_mut()[old[&path]].text = "changed later";
    }
    assert!(disk.is_ours());
    assert_eq!(
        disk.texts(&store()),
        [
            ("Lockdown.json".to_owned(), "our setting"),
            ("learned-routes".to_owned(), "our routes"),
        ]
    );
}

/// Then the registry says on, and there is no setting: that blocks
/// (`lockdown::at_start`).
#[test]
fn a_setting_or_store_that_somebody_else_owns_is_moved_and_its_routes_stay() {
    let taken_setting = Disk::with([
        ("", directory(closed()), ""),
        ("lockdown.json", file(locked()), "taken setting"),
        ("learned-routes", file(locked()), "our routes"),
    ]);
    let taken_store = Disk::with([
        ("", directory(locked()), ""),
        ("lockdown.json", file(locked()), "taken setting"),
        ("learned-routes", file(locked()), "our routes"),
    ]);
    // A user who was let in replaced it.
    let planted_setting = Disk::with([
        ("", directory(loosened()), ""),
        ("lockdown.json", file(locked()), "taken setting"),
        ("learned-routes", file(loosened()), "our routes"),
    ]);
    for disk in [taken_setting, taken_store, planted_setting] {
        assert_eq!(taken_over(&disk).unwrap().len(), 1);
        assert!(disk.is_ours());
        assert_eq!(
            disk.texts(&store()),
            [("learned-routes".to_owned(), "our routes")]
        );
    }
}

/// A setting that is too long to be one must not become one by being cut.
#[test]
fn a_setting_that_is_too_long_stays_too_long() {
    let long = " ".repeat(2 * crate::lockdown::MAX_BYTES as usize).leak();
    let disk = Disk::with([
        ("", directory(loosened()), ""),
        ("lockdown.json", file(loosened()), long),
    ]);
    taken_over(&disk).unwrap();
    let length = disk.texts(&store())[0].1.len() as u64;
    assert_eq!(length, crate::lockdown::MAX_BYTES + 1);
}

/// Each start that fails leaves the old setting where it was or none, which
/// blocks while the registry says on; never another one. A next start ends well.
#[test]
fn a_failure_at_every_step_of_a_renewal_never_leaves_another_setting() {
    let one_file = || {
        Disk::with([
            ("", directory(closed()), ""),
            ("lockdown.json", file(loosened()), "our setting"),
            ("learned-routes", file(loosened()), "our routes"),
        ])
    };
    for make in [let_in, one_file] {
        let mut lost = 0;
        for call in 0.. {
            let mut disk = make();
            disk.fails = Some(call);
            if taken_over(&disk).is_ok() {
                assert!(call > 5, "{call}");
                break;
            }
            // Nowhere on the disk is it gone.
            assert!(disk.all_texts().contains(&"our setting"), "call {call}");
            disk.fails = None;
            taken_over(&disk).unwrap();
            assert!(disk.is_ours(), "call {call}");
            let texts = disk.texts(&store());
            let setting = texts.iter().find(|(name, _)| name == "lockdown.json");
            match setting {
                Some((_, text)) => assert_eq!(*text, "our setting"),
                None => lost += 1,
            }
        }
        // Only when the new directory was made and could not be written to, or
        // the old one was moved and the new one could not be made.
        assert!(lost <= 3, "{lost}");
    }
}

/// The old directory went, and a user was faster than the service.
#[test]
fn what_is_planted_during_a_renewal_is_not_read() {
    let mut disk = let_in();
    disk.replanted = true;
    // Planted again each time: given up, with nothing of the planted one kept.
    assert!(taken_over(&disk).is_err());
    assert!(disk.listed.borrow().is_empty());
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
    inspected_as(disk, true)
}

fn inspected_as(disk: &Disk, known: bool) -> (Remains, usize) {
    let mut moved = Vec::new();
    let remains = inspect(disk, known, &store(), &mut moved);
    (remains, moved.len())
}

fn holds_nothing(remains: &Remains) -> bool {
    matches!(
        remains,
        Remains::Nothing {
            moved: Ok(()),
            routes: Ok(None)
        }
    )
}

#[test]
fn restore_answers_for_every_state_of_the_store() {
    let (remains, moved) = inspected(&Disk::default());
    assert!(holds_nothing(&remains) && moved == 0);

    let disk = used();
    let (remains, moved) = inspected(&disk);
    assert!(
        matches!(
            remains,
            Remains::Ours {
                settled: Ok(()),
                trusted: true
            }
        ) && moved == 0
    );
    assert_eq!(disk.texts(&store()).len(), 3);

    // Its access list lets nobody in, not even the service.
    let shut = descriptor(LOCAL_SYSTEM, Some(&[]));
    let disk = Disk::with([
        ("", directory(shut.clone()), ""),
        ("lockdown.json", file(shut), "our setting"),
    ]);
    let (remains, moved) = inspected(&disk);
    assert!(
        matches!(
            remains,
            Remains::Ours {
                settled: Ok(()),
                trusted: true
            }
        ) && moved == 0
    );
    assert!(disk.is_ours());

    for disk in [
        planted(),
        Disk::with([("", file(locked()), "a file")]),
        Disk::with([("", junction(), "a junction")]),
    ] {
        let (remains, moved) = inspected(&disk);
        assert!(holds_nothing(&remains) && moved == 1);
        assert!(!disk.paths.borrow().contains_key(&store()));
    }

    let disk = accepted_with_planted_children();
    let (remains, moved) = inspected(&disk);
    assert!(
        matches!(
            remains,
            Remains::Ours {
                settled: Ok(()),
                trusted: true
            }
        ) && moved == 2
    );

    // Held open: reported, and nothing in it is anybody's business.
    let disk = planted();
    disk.nodes.borrow_mut()[0].held = true;
    let (remains, _) = inspected(&disk);
    assert!(matches!(remains, Remains::Nothing { moved: Err(_), .. }));
    let disk = accepted_with_planted_children();
    disk.nodes.borrow_mut()[1].held = true;
    let (remains, _) = inspected(&disk);
    assert!(matches!(
        remains,
        Remains::Ours {
            settled: Err(_),
            ..
        }
    ));
}

#[test]
fn restore_finds_the_routes_of_a_store_that_others_were_let_into_or_took() {
    let disk = let_in();
    let (remains, _) = inspected(&disk);
    assert!(matches!(
        remains,
        Remains::Ours {
            settled: Ok(()),
            trusted: false
        }
    ));
    assert!(disk.is_ours());
    let kept = disk.texts(&store());
    assert!(kept.contains(&("learned-routes".to_owned(), "our routes")));

    let taken = || {
        Disk::with([
            ("", directory(locked()), ""),
            ("learned-routes", file(locked()), "our routes"),
        ])
    };
    let (remains, moved) = inspected(&taken());
    assert!(matches!(
        remains,
        Remains::Nothing { moved: Ok(()), routes: Ok(Some(routes)) } if routes == b"our routes"
    ));
    assert_eq!(moved, 1);
    // Never the service's: planted.
    for disk in [taken(), let_in()] {
        let (remains, moved) = inspected_as(&disk, false);
        assert!(holds_nothing(&remains) && moved == 1);
    }
    // Not read: it stays for another try, and that is no success.
    let mut disk = taken();
    disk.fails = Some(3);
    let (remains, moved) = inspected(&disk);
    assert!(matches!(remains, Remains::Nothing { routes: Err(_), .. }) && moved == 0);
}

/// What a recovery keeps the record for.
#[test]
fn a_start_after_restore_keeps_only_a_directory_it_would_have_kept_before() {
    let disk = used();
    let kept = disk.texts(&store());
    let (remains, _) = inspected(&disk);
    assert!(matches!(remains, Remains::Ours { trusted: true, .. }));
    assert!(taken_over(&disk).unwrap().is_empty());
    assert_eq!(disk.texts(&store()), kept);

    // Closed by the first try. Without the record, the next start moves it.
    let disk = let_in();
    for known in [true, false] {
        let (remains, _) = inspected_as(&disk, known);
        assert!(matches!(remains, Remains::Ours { trusted: false, .. }));
    }
    assert_eq!(start(&disk, false).unwrap().len(), 1);

    // Closed, but never known to be the service's.
    let (remains, _) = inspected_as(&used(), false);
    assert!(matches!(remains, Remains::Ours { trusted: false, .. }));
}

#[test]
fn restore_always_answers_whichever_call_fails() {
    for make in [planted, accepted_with_planted_children, used, let_in] {
        for call in 0..60 {
            let mut disk = make();
            disk.fails = Some(call);
            inspected(&disk);
        }
    }
}

/// What a directory below Program Files inherits.
fn program_files_list() -> Vec<Vec<u8>> {
    const USERS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 33, 2, 0, 0];
    vec![
        entry(0, 0x13, FULL, TRUSTED_INSTALLER),
        entry(0, 0x13, FULL, LOCAL_SYSTEM),
        entry(0, 0x13, FULL, ADMINISTRATORS),
        entry(0, 0x13, READ, USERS),
        entry(0, 0x1B, 0x1000_0000, CREATOR_OWNER),
    ]
}

#[test]
fn an_installed_object_is_one_only_administrators_can_change() {
    let list = program_files_list();
    for owner in [LOCAL_SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER] {
        assert_eq!(
            installed_fault(&directory(descriptor(owner, Some(&list)))),
            None
        );
    }
    // A user can give a file they may read a second name.
    let mut linked = file(descriptor(LOCAL_SYSTEM, Some(&list)));
    linked.links = 2;
    assert_eq!(installed_fault(&linked), None);
}

#[test]
fn an_installed_object_that_others_can_change_is_refused() {
    let with = |more: Vec<u8>| {
        let mut list = program_files_list();
        list.push(more);
        directory(descriptor(LOCAL_SYSTEM, Some(&list)))
    };
    for more in [
        entry(0, 0, FULL, USER),
        // One right alone: to add a file, to delete one inside.
        entry(0, 0, 0x2, USER),
        entry(0, 0, 0x40, USER),
        entry(0, INHERITED_INSIDE, FULL, USER),
        entry(0, 0, FULL, CREATOR_OWNER),
        // A conditional entry.
        entry(9, 0, READ, USER),
    ] {
        assert!(installed_fault(&with(more.clone())).is_some(), "{more:?}");
    }
    let list = program_files_list();
    for descriptor in [
        descriptor(USER, Some(&list)),
        descriptor(LOCAL_SYSTEM, None),
        Vec::new(),
    ] {
        assert!(installed_fault(&directory(descriptor)).is_some());
    }
    let link = Description {
        reparse_point: true,
        ..directory(descriptor(LOCAL_SYSTEM, Some(&list)))
    };
    assert_eq!(installed_fault(&link), Some("is a link"));
}
