//! Installed apps from their desktop entries, and the user's systemd manager.
use super::entry::{Fields, Units, arguments, escaped, forwards};
use base64::{Engine, engine::general_purpose::STANDARD};
use gio::{
    DesktopAppInfo,
    glib::{self, Variant},
    prelude::*,
};
use mastervpn_core::app_rules::{AppKind, AppMode, AppRefusal, InstalledApp};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const SYSTEMD: &str = "org.freedesktop.systemd1";
const MANAGER: &str = "/org/freedesktop/systemd1";
const TIMEOUT_MILLIS: i32 = 5000;
/// Where snapd puts the entries of installed snaps.
const SNAP_ENTRIES: &str = "/var/lib/snapd/desktop/applications";
/// Our file in each drop-in directory.
const DROP_IN: &str = "mastervpn.conf";
const MAX_ICON: u64 = 512 * 1024;
/// Where an entry may name its icon by path: what packages install.
const ICON_TREES: &[&str] = &["/usr", "/opt", "/snap", "/var/lib/snapd"];

/// What an app needs of this one's environment. The user's manager has these
/// only where the desktop hands them over.
const ENVIRONMENT: &[&str] = &[
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_DESKTOP",
    "XDG_SESSION_TYPE",
    "DESKTOP_SESSION",
    "LANG",
    "LANGUAGE",
    "XMODIFIERS",
    "GTK_IM_MODULE",
    "QT_IM_MODULE",
];

fn failed<T>(_: T) -> String {
    "The app could not be started.".into()
}

fn no_session<T>(_: T) -> String {
    "Your systemd user session could not be reached.".into()
}

struct App {
    info: DesktopAppInfo,
    id: String,
    units: Units,
}

impl App {
    fn read(info: DesktopAppInfo) -> Option<Self> {
        let id = info.id()?.strip_suffix(".desktop")?.to_string();
        let key = |key| info.string(key).map(|value| value.to_string());
        let units = if let Some(flatpak) = key("X-Flatpak") {
            Units::flatpak(&flatpak)
        } else if info
            .filename()
            .is_some_and(|file| file.starts_with(SNAP_ENTRIES))
        {
            // Older snapd names both only in the file's name.
            let (instance, app) = match (key("X-SnapInstanceName"), key("X-SnapAppName")) {
                (Some(instance), Some(app)) => (instance, app),
                _ => {
                    let (instance, app) = id.rsplit_once('_')?;
                    (instance.to_string(), app.to_string())
                }
            };
            Units::snap(&instance, &app)?
        } else {
            Units::native(&id)
        };
        Some(Self { info, id, units })
    }

    fn find(id: &str) -> Option<Self> {
        DesktopAppInfo::new(&format!("{id}.desktop")).and_then(Self::read)
    }

    fn command(&self) -> Option<Vec<String>> {
        let file = self.info.filename()?;
        let icon = self.info.string("Icon");
        let command = arguments(
            &self.info.string("Exec")?,
            &Fields {
                name: &self.info.name(),
                icon: icon.as_deref(),
                file: file.to_str()?,
            },
        )?;
        (!forwards(&command)).then_some(command)
    }

    fn refusal(&self) -> Option<AppRefusal> {
        if self.info.boolean("Terminal") {
            Some(AppRefusal::Terminal)
        } else if self.command().is_none() {
            Some(AppRefusal::NotStartable)
        } else {
            None
        }
    }
}

pub(super) fn installed() -> Vec<InstalledApp> {
    let own = std::env::current_exe().ok();
    let own = own.as_deref().and_then(Path::file_name);
    let mut apps: Vec<InstalledApp> = gio::AppInfo::all()
        .into_iter()
        .filter(|info| info.should_show() && info.executable().file_name() != own)
        .filter_map(|info| App::read(info.downcast::<DesktopAppInfo>().ok()?))
        .map(|app| InstalledApp {
            name: app.info.name().to_string(),
            kind: app.units.kind,
            refusal: app.refusal(),
            id: app.id,
        })
        .collect();
    apps.sort_by_cached_key(|app| (app.name.to_lowercase(), app.id.clone()));
    apps
}

pub(super) fn icon(id: &str) -> Option<String> {
    let name = App::find(id)?.info.string("Icon")?.to_string();
    let file = if name.starts_with('/') {
        packaged_icon(Path::new(&name), ICON_TREES)?
    } else {
        let mut roots = vec![glib::user_data_dir()];
        roots.extend(glib::system_data_dirs());
        roots.extend([
            "/var/lib/flatpak/exports/share".into(),
            glib::user_data_dir().join("flatpak/exports/share"),
        ]);
        themed_icon(&roots, &name)?
    };
    image(&file)
}

/// `path` without links, if that is inside one of `trees`.
fn packaged_icon(path: &Path, trees: &[&str]) -> Option<PathBuf> {
    let path = path.canonicalize().ok()?;
    trees
        .iter()
        .any(|tree| path.starts_with(tree))
        .then_some(path)
}

/// The size a chip shows first; the fallback theme is where apps put theirs.
fn themed_icon(roots: &[PathBuf], name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        return None;
    }
    let sizes = [
        "64x64", "48x48", "scalable", "128x128", "256x256", "512x512", "32x32",
    ];
    let themed = sizes.iter().flat_map(|size| {
        roots
            .iter()
            .map(move |root| root.join("icons/hicolor").join(size).join("apps"))
    });
    themed
        .chain(roots.iter().map(|root| root.join("pixmaps")))
        .flat_map(|directory| {
            [
                format!("{name}.png"),
                format!("{name}.svg"),
                name.to_string(),
            ]
            .map(|file| directory.join(file))
        })
        .find(|file| file.is_file())
}

fn image(file: &Path) -> Option<String> {
    let kind = match file.extension()?.to_str()? {
        "png" => "image/png",
        "svg" => "image/svg+xml",
        _ => return None,
    };
    if !file.is_file() {
        return None;
    }
    let mut content = Vec::new();
    let mut source = fs::File::open(file).ok()?.take(MAX_ICON + 1);
    source.read_to_end(&mut content).ok()?;
    if content.len() as u64 > MAX_ICON {
        return None;
    }
    Some(format!("data:{kind};base64,{}", STANDARD.encode(content)))
}

fn session() -> Result<gio::DBusConnection, String> {
    gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).map_err(no_session)
}

fn call(
    bus: &gio::DBusConnection,
    path: &str,
    interface: &str,
    method: &str,
    arguments: &Variant,
) -> Result<Variant, glib::Error> {
    bus.call_sync(
        Some(SYSTEMD),
        path,
        interface,
        method,
        Some(arguments),
        None,
        gio::DBusCallFlags::NO_AUTO_START,
        TIMEOUT_MILLIS,
        gio::Cancellable::NONE,
    )
}

fn manage(
    bus: &gio::DBusConnection,
    method: &str,
    arguments: &Variant,
) -> Result<Variant, glib::Error> {
    let interface = format!("{SYSTEMD}.Manager");
    call(bus, MANAGER, &interface, method, arguments)
}

fn property(bus: &gio::DBusConnection, unit: &str, of: &str, name: &str) -> Option<String> {
    let arguments = (format!("{SYSTEMD}.{of}"), name).to_variant();
    call(
        bus,
        unit,
        "org.freedesktop.DBus.Properties",
        "Get",
        &arguments,
    )
    .ok()?
    .try_child_value(0)?
    .as_variant()?
    .str()
    .map(str::to_owned)
}

/// A slice that was started stays until the user signs out, with no app in
/// it too.
pub(super) fn start_slice(mode: AppMode) -> Result<(), String> {
    let bus = session()?;
    manage(&bus, "StartUnit", &(mode.slice(), "fail").to_variant()).map_err(no_session)?;
    let started = Instant::now();
    loop {
        let unit = manage(&bus, "GetUnit", &(mode.slice(),).to_variant())
            .ok()
            .and_then(|reply| reply.try_child_value(0))
            .and_then(|path| path.str().map(str::to_owned));
        if unit
            .and_then(|unit| property(&bus, &unit, "Unit", "ActiveState"))
            .is_some_and(|state| state == "active")
        {
            return Ok(());
        }
        if started.elapsed() > Duration::from_secs(2) {
            return Err(no_session(()));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Starts the app as a service of its own in the slice, which its processes
/// inherit. The caller has the slice and the controller ready.
pub(super) fn open(id: &str, mode: AppMode) -> Result<(), String> {
    let app = App::find(id).ok_or("This app is no longer installed.")?;
    if app.refusal().is_some() {
        return Err("This app cannot be started with an exit of its own.".into());
    }
    let command = app.command().ok_or_else(|| failed(()))?;
    let program = glib::find_program_in_path(&command[0])
        .and_then(|path| path.to_str().map(str::to_owned))
        .filter(|path| path.starts_with('/'))
        .ok_or("This app's program is missing.")?;
    if app.units.kind != AppKind::Native && !placed(&app.units, mode) {
        return Err("Save the routing map before opening this app.".into());
    }
    let environment: Vec<String> = ENVIRONMENT
        .iter()
        .filter_map(|name| Some(format!("{name}={}", std::env::var(name).ok()?)))
        .collect();
    let mut properties = service(&app.info.name(), mode, &program, &command, &environment);
    if let Some(directory) = app.info.string("Path").filter(|path| path.starts_with('/')) {
        properties.push(("WorkingDirectory".into(), directory.as_str().to_variant()));
    }
    let unit = format!(
        "app-mastervpn-{}-{}.service",
        escaped(&app.id),
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    let others: Vec<(String, Vec<(String, Variant)>)> = Vec::new();
    manage(
        &session()?,
        "StartTransientUnit",
        &(unit, "fail", properties, others).to_variant(),
    )
    .map(drop)
    .map_err(failed)
}

fn service(
    name: &str,
    mode: AppMode,
    program: &str,
    command: &[String],
    environment: &[String],
) -> Vec<(String, Variant)> {
    // systemd reads "$" in arguments as a variable; "$$" is the character.
    let command: Vec<String> = command.iter().map(|word| word.replace('$', "$$")).collect();
    vec![
        ("Description".into(), name.to_variant()),
        ("Slice".into(), mode.slice().to_variant()),
        ("Type".into(), "exec".to_variant()),
        // A launcher that exits leaves the app it started.
        ("KillMode".into(), "process".to_variant()),
        ("CollectMode".into(), "inactive-or-failed".to_variant()),
        ("Environment".into(), environment.to_variant()),
        (
            "ExecStart".into(),
            vec![(program.to_string(), command, false)].to_variant(),
        ),
    ]
}

pub(super) fn outside(ids: &[String], mode: AppMode) -> Result<Vec<String>, String> {
    let apps: Vec<App> = ids.iter().filter_map(|id| App::find(id)).collect();
    if apps.is_empty() {
        return Ok(Vec::new());
    }
    let bus = session()?;
    let listed = manage(
        &bus,
        "ListUnitsByPatterns",
        &(vec!["active"], vec!["app-*", "snap.*"]).to_variant(),
    )
    .map_err(no_session)?;
    let units = listed.try_child_value(0).ok_or_else(|| no_session(()))?;
    let mut outside = BTreeSet::new();
    for unit in units.iter() {
        let text = |index| {
            unit.try_child_value(index)
                .and_then(|value| value.str().map(str::to_owned))
        };
        let (Some(name), Some(path)) = (text(0), text(6)) else {
            continue;
        };
        for app in apps.iter().filter(|app| app.units.owns(&name)) {
            let kind = if name.ends_with(".scope") {
                "Scope"
            } else {
                "Service"
            };
            if property(&bus, &path, kind, "Slice").is_some_and(|slice| slice != mode.slice()) {
                outside.insert(app.id.clone());
            }
        }
    }
    Ok(outside.into_iter().collect())
}

fn unit_directory() -> PathBuf {
    glib::user_config_dir().join("systemd/user")
}

fn drop_in(mode: AppMode) -> String {
    format!(
        "# Written by MasterVPN for an app on its routing map.\n[Scope]\nSlice={}\n",
        mode.slice()
    )
}

fn placed(units: &Units, mode: AppMode) -> bool {
    units.drop_in().is_some_and(|directory| {
        fs::read_to_string(unit_directory().join(directory).join(DROP_IN))
            .is_ok_and(|content| content == drop_in(mode))
    })
}

pub(super) fn place(ids: &[String], mode: AppMode) -> Result<(), String> {
    let wanted: BTreeMap<String, String> = ids
        .iter()
        .filter_map(|id| App::find(id)?.units.drop_in())
        .map(|directory| (directory, drop_in(mode)))
        .collect();
    let changed = write_drop_ins(&unit_directory(), &wanted)
        .map_err(|_| "The apps' systemd settings could not be saved.")?;
    if changed {
        manage(&session()?, "Reload", &().to_variant()).map_err(no_session)?;
    }
    Ok(())
}

/// Makes our file exist in the `wanted` directories alone; whether anything
/// changed. Other files are left as they are.
fn write_drop_ins(root: &Path, wanted: &BTreeMap<String, String>) -> io::Result<bool> {
    let mut changed = false;
    let entries = match fs::read_dir(root) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        entries => Some(entries?),
    };
    for entry in entries.into_iter().flatten() {
        let entry = entry?;
        let name = entry.file_name();
        let ours = name.to_str().is_some_and(|name| {
            name.ends_with("-.scope.d")
                && (name.starts_with("app-flatpak-") || name.starts_with("snap."))
                && !wanted.contains_key(name)
        });
        let file = entry.path().join(DROP_IN);
        if ours && file.is_file() {
            fs::remove_file(&file)?;
            // Only when it is empty.
            let _ = fs::remove_dir(entry.path());
            changed = true;
        }
    }
    for (directory, content) in wanted {
        let directory = root.join(directory);
        let file = directory.join(DROP_IN);
        if fs::read_to_string(&file).is_ok_and(|before| before == *content) {
            continue;
        }
        fs::create_dir_all(&directory)?;
        fs::write(&file, content)?;
        changed = true;
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("mastervpn-apps-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn drop_ins_follow_the_map_and_leave_other_files() {
        let scratch = Scratch::new();
        let root = scratch.0.join("systemd/user");
        let flatpak = Units::flatpak("org.example.App").drop_in().unwrap();
        let snap = Units::snap("a-snap", "app").unwrap().drop_in().unwrap();
        let wanted = |names: &[&String], mode| {
            names
                .iter()
                .map(|name| (name.to_string(), drop_in(mode)))
                .collect::<BTreeMap<_, _>>()
        };
        assert!(!write_drop_ins(&root, &BTreeMap::new()).unwrap());
        let both = wanted(&[&flatpak, &snap], AppMode::Direct);
        assert!(write_drop_ins(&root, &both).unwrap());
        assert!(!write_drop_ins(&root, &both).unwrap());
        let content = fs::read_to_string(root.join(&flatpak).join(DROP_IN)).unwrap();
        assert!(content.ends_with("[Scope]\nSlice=mastervpn-direct.slice\n"));

        // The user's own settings, for the same units and for others.
        fs::write(root.join(&snap).join("own.conf"), "[Scope]\n").unwrap();
        fs::create_dir(root.join("other.service.d")).unwrap();
        fs::write(root.join("other.service.d").join(DROP_IN), "").unwrap();
        assert!(write_drop_ins(&root, &wanted(&[&flatpak], AppMode::TunnelOnly)).unwrap());
        let content = fs::read_to_string(root.join(&flatpak).join(DROP_IN)).unwrap();
        assert!(content.contains("mastervpn-tunnel.slice"));
        assert!(!root.join(&snap).join(DROP_IN).exists());
        assert!(root.join(&snap).join("own.conf").exists());
        assert!(root.join("other.service.d").join(DROP_IN).exists());
        assert!(write_drop_ins(&root, &BTreeMap::new()).unwrap());
        assert!(!root.join(&flatpak).exists());
    }

    #[test]
    fn the_service_is_what_systemd_expects() {
        let command = ["app".to_string(), "$HOME".to_string()];
        let properties = service("An app", AppMode::Direct, "/usr/bin/app", &command, &[]);
        let others: Vec<(String, Vec<(String, Variant)>)> = Vec::new();
        let call = ("unit.service", "fail", properties.clone(), others).to_variant();
        assert_eq!(call.type_().as_str(), "(ssa(sv)a(sa(sv)))");
        let start = &properties
            .iter()
            .find(|(name, _)| name == "ExecStart")
            .unwrap()
            .1;
        assert_eq!(start.type_().as_str(), "a(sasb)");
        assert!(start.print(false).contains("'$$HOME'"));
        let environment = &properties
            .iter()
            .find(|(name, _)| name == "Environment")
            .unwrap()
            .1;
        assert_eq!(environment.type_().as_str(), "as");
    }

    #[test]
    fn icons_come_from_the_fallback_theme_and_stay_small() {
        let scratch = Scratch::new();
        let roots = [scratch.0.clone()];
        let directory = scratch.0.join("icons/hicolor/48x48/apps");
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("app.png"), b"png").unwrap();
        let found = themed_icon(&roots, "app").unwrap();
        assert_eq!(image(&found).unwrap(), "data:image/png;base64,cG5n");
        assert_eq!(themed_icon(&roots, "../apps/app"), None);
        assert_eq!(themed_icon(&roots, "other"), None);
        fs::write(directory.join("app.xpm"), b"xpm").unwrap();
        assert_eq!(image(&directory.join("app.xpm")), None);
        let big = fs::File::create(directory.join("big.png")).unwrap();
        big.set_len(MAX_ICON + 1).unwrap();
        assert_eq!(image(&directory.join("big.png")), None);
    }

    #[test]
    fn an_icon_named_by_path_is_a_packages_own() {
        let scratch = Scratch::new();
        let [tree, outside] = ["tree", "outside"].map(|name| scratch.0.join(name));
        for directory in [&tree, &outside] {
            fs::create_dir(directory).unwrap();
            fs::write(directory.join("app.png"), b"png").unwrap();
        }
        std::os::unix::fs::symlink(outside.join("app.png"), tree.join("link.png")).unwrap();
        let trees = [tree.to_str().unwrap()];
        assert!(packaged_icon(&tree.join("app.png"), &trees).is_some());
        for refused in ["../outside/app.png", "link.png", "missing.png"] {
            assert_eq!(packaged_icon(&tree.join(refused), &trees), None);
        }
    }

    /// Everything this module asks of systemd, by an app that notes where it
    /// runs. `scripts/linux/app-rules-smoke.py` runs it as a user of its own.
    #[test]
    #[ignore = "starts a program through this user's systemd"]
    fn opens_an_app_in_its_slice() {
        let entries = glib::user_data_dir().join("applications");
        let found = std::env::temp_dir().join(format!("mastervpn-app-{}", uuid::Uuid::new_v4()));
        let script = found.with_extension("sh");
        let id = "org.example.MasterVpnSmoke";
        fs::create_dir_all(&entries).unwrap();
        fs::write(
            &script,
            format!("cat /proc/self/cgroup > {}\n", found.display()),
        )
        .unwrap();
        let entry = entries.join(format!("{id}.desktop"));
        fs::write(
            &entry,
            format!(
                "[Desktop Entry]\nType=Application\nName=Smoke\nExec=/bin/sh {}\n",
                script.display()
            ),
        )
        .unwrap();

        let cgroup = |mode| {
            start_slice(mode).unwrap();
            open(id, mode).unwrap();
            let started = Instant::now();
            while fs::read_to_string(&found).unwrap_or_default().is_empty() {
                assert!(started.elapsed() < Duration::from_secs(10));
                std::thread::sleep(Duration::from_millis(50));
            }
            let cgroup = fs::read_to_string(&found).unwrap();
            fs::remove_file(&found).unwrap();
            cgroup
        };
        for mode in [AppMode::Direct, AppMode::TunnelOnly] {
            assert!(cgroup(mode).contains(&format!("/mastervpn.slice/{}/", mode.slice())));
            assert!(outside(&[id.into()], mode).unwrap().is_empty());
        }
        fs::remove_file(entry).unwrap();
        fs::remove_file(script).unwrap();
    }
}
