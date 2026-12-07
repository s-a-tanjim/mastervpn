use super::*;
use std::{
    fs::File,
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::PathBuf,
};

struct Fixture {
    root: PathBuf,
    run: PathBuf,
    directory: PathBuf,
    owner: u32,
}

impl Fixture {
    fn new() -> Self {
        let root =
            std::env::temp_dir().join(format!("mastervpn-readiness-{}", uuid::Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let run = root.join("run");
        let directory = run.join("mastervpn");
        fs::create_dir(&run).unwrap();
        fs::create_dir(&directory).unwrap();
        mode(&run, 0o755);
        mode(&directory, 0o755);
        let owner = fs::symlink_metadata(&root).unwrap().uid();
        Self {
            root,
            run,
            directory,
            owner,
        }
    }

    fn check(&self) -> ReadinessCheck {
        inspect(&self.run, self.owner, &|path| fs::symlink_metadata(path))
    }

    fn lock(&self) -> PathBuf {
        let path = self.directory.join("startup.lock");
        File::create(&path).unwrap();
        mode(&path, 0o600);
        path
    }

    fn marker(&self) -> PathBuf {
        let path = self.directory.join("package-maintenance");
        fs::create_dir(&path).unwrap();
        mode(&path, 0o700);
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn fingerprint(path: &Path) -> (u64, u64, u64, u32, i64, i64, i64, i64) {
    let m = fs::symlink_metadata(path).unwrap();
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.mode(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}

#[test]
fn missing_runtime_or_lock_is_observed_without_creating_files() {
    let fixture = Fixture::new();
    assert_eq!(fixture.check().state, CheckState::Detected);
    assert!(!fixture.directory.join("startup.lock").exists());
    fs::remove_dir(&fixture.directory).unwrap();
    let check = fixture.check();
    assert_eq!(check.state, CheckState::Detected);
    assert_eq!(check.detail, CLEAR);
    assert!(!fixture.directory.exists());
    fs::remove_dir(&fixture.run).unwrap();
    assert_eq!(fixture.check().state, CheckState::Unverified);
    assert!(!fixture.run.exists());
}

#[test]
fn pending_maintenance_survives_checks_without_touching_lock_or_private_contents() {
    let fixture = Fixture::new();
    let lock = fixture.lock();
    let marker = fixture.marker();
    let secret = marker.join("PRIVATE-REPAIR-CANARY");
    fs::write(&secret, "PRIVATE-PACKAGE-CONTENTS").unwrap();
    let before = [&lock, &marker, &secret].map(|p| fingerprint(p));
    let writer = File::options().read(true).write(true).open(&lock).unwrap();
    writer.try_lock().unwrap();
    for _ in 0..2 {
        let check = fixture.check();
        assert_eq!(check.id, "controller-startup");
        assert_eq!(check.state, CheckState::Blocked);
        assert_eq!(check.detail, PENDING);
        assert!(!serde_json::to_string(&check).unwrap().contains("PRIVATE"));
        assert_eq!(before, [&lock, &marker, &secret].map(|p| fingerprint(p)));
    }
    // Metadata cannot distinguish active and interrupted package operations.
    drop(writer);
    assert_eq!(fixture.check().state, CheckState::Blocked);
    fs::remove_file(secret).unwrap();
    fs::remove_dir(marker).unwrap();
    assert_eq!(fixture.check().state, CheckState::Detected);
    assert_eq!(before[0], fingerprint(&lock));
}

#[test]
fn unsafe_runtime_directories_are_blocked_without_following_symlinks() {
    let fixture = Fixture::new();
    for path in [&fixture.run, &fixture.directory] {
        for permissions in [0o777, 0o775, 0o750] {
            mode(path, permissions);
            assert_eq!(fixture.check().state, CheckState::Blocked);
        }
        mode(path, 0o755);
    }
    assert_eq!(
        inspect(&fixture.run, fixture.owner.wrapping_add(1), &|p| {
            fs::symlink_metadata(p)
        })
        .state,
        CheckState::Blocked
    );
    fs::remove_dir(&fixture.directory).unwrap();
    symlink(
        fixture.root.join("PRIVATE-DANGLING-TARGET"),
        &fixture.directory,
    )
    .unwrap();
    assert_eq!(fixture.check().detail, UNSAFE);
    fs::remove_file(&fixture.directory).unwrap();
    fs::remove_dir(&fixture.run).unwrap();
    symlink(fixture.root.join("PRIVATE-DANGLING-TARGET"), &fixture.run).unwrap();
    assert_eq!(fixture.check().state, CheckState::Blocked);
}

#[test]
fn unsafe_lock_types_permissions_links_and_contents_require_repair() {
    let fixture = Fixture::new();
    let lock = fixture.lock();
    assert_eq!(fixture.check().state, CheckState::Detected);
    for permissions in [0o644, 0o666, 0o400, 0o4600] {
        mode(&lock, permissions);
        assert_eq!(fixture.check().detail, UNSAFE);
    }
    mode(&lock, 0o600);
    let alias = fixture.root.join("alias");
    fs::hard_link(&lock, &alias).unwrap();
    assert_eq!(fixture.check().state, CheckState::Blocked);
    fs::remove_file(alias).unwrap();
    fs::write(&lock, "PRIVATE-LOCK-CONTENTS").unwrap();
    let before = fingerprint(&lock);
    assert_eq!(fixture.check().detail, UNSAFE);
    assert_eq!(fingerprint(&lock), before);
    fs::remove_file(&lock).unwrap();
    symlink(fixture.root.join("PRIVATE-DANGLING-TARGET"), &lock).unwrap();
    assert_eq!(fixture.check().detail, UNSAFE);
    fs::remove_file(&lock).unwrap();
    fs::create_dir(&lock).unwrap();
    assert_eq!(fixture.check().state, CheckState::Blocked);
}

#[test]
fn unexpected_marker_entries_remain_blocked_and_are_never_removed() {
    let fixture = Fixture::new();
    let marker = fixture.marker();
    for permissions in [0o755, 0o770, 0o1700] {
        mode(&marker, permissions);
        assert_eq!(fixture.check().detail, UNSAFE);
        assert!(marker.is_dir());
    }
    fs::remove_dir(&marker).unwrap();
    symlink(fixture.root.join("PRIVATE-DANGLING-TARGET"), &marker).unwrap();
    assert_eq!(fixture.check().detail, UNSAFE);
    fs::remove_file(&marker).unwrap();
    fs::write(&marker, "PRIVATE-MARKER-CONTENTS").unwrap();
    assert_eq!(fixture.check().state, CheckState::Blocked);
    assert_eq!(
        fs::read_to_string(&marker).unwrap(),
        "PRIVATE-MARKER-CONTENTS"
    );
}

#[test]
fn inspection_errors_never_claim_clear_or_disclose_raw_error_text() {
    let fixture = Fixture::new();
    for failed in [
        fixture.run.clone(),
        fixture.directory.clone(),
        fixture.directory.join("startup.lock"),
        fixture.directory.join("package-maintenance"),
    ] {
        for kind in [io::ErrorKind::PermissionDenied, io::ErrorKind::Other] {
            let check = inspect(&fixture.run, fixture.owner, &|path| {
                if path == failed {
                    Err(io::Error::new(kind, "PRIVATE-ERROR-PATH"))
                } else {
                    fs::symlink_metadata(path)
                }
            });
            assert_eq!(check.state, CheckState::Unverified);
            assert_eq!(check.detail, UNKNOWN);
        }
    }
}
