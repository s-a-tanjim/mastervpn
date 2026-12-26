//! A desktop entry's `Exec` line as an argument vector, and the names of the
//! systemd units an app runs in. Nothing is handed to a shell.
use mastervpn_core::app_rules::AppKind;

/// Programs that ask a running process to open the app: it would start
/// outside the slice.
const FORWARDERS: &[&str] = &[
    "busctl",
    "dbus-send",
    "exo-open",
    "gapplication",
    "gdbus",
    "gio",
    "gtk-launch",
    "kioclient",
    "kioclient5",
    "kstart",
    "kstart5",
    "qdbus",
    "systemctl",
    "systemd-run",
    "xdg-open",
];
const MAX_ARGUMENTS: usize = 256;

/// What field codes stand for.
pub(super) struct Fields<'a> {
    pub(super) name: &'a str,
    pub(super) icon: Option<&'a str>,
    pub(super) file: &'a str,
}

/// The arguments of `Exec`, for no files; `None` for a line this cannot read.
pub(super) fn arguments(exec: &str, fields: &Fields) -> Option<Vec<String>> {
    let mut arguments = Vec::new();
    for word in words(exec)? {
        match word.as_str() {
            // Files and links to open, and codes that no longer mean anything.
            "%f" | "%F" | "%u" | "%U" | "%d" | "%D" | "%n" | "%N" | "%v" | "%m" => {}
            "%i" => {
                if let Some(icon) = fields.icon.filter(|icon| !icon.is_empty()) {
                    arguments.extend(["--icon".to_string(), icon.to_string()]);
                }
            }
            _ => arguments.push(expand(&word, fields)?),
        }
    }
    let first = arguments.first()?;
    (!first.is_empty() && !first.contains('=') && arguments.len() <= MAX_ARGUMENTS)
        .then_some(arguments)
}

fn expand(word: &str, fields: &Fields) -> Option<String> {
    let mut text = String::with_capacity(word.len());
    let mut characters = word.chars();
    while let Some(character) = characters.next() {
        if character != '%' {
            text.push(character);
            continue;
        }
        match characters.next()? {
            '%' => text.push('%'),
            'c' => text.push_str(fields.name),
            'k' => text.push_str(fields.file),
            'f' | 'F' | 'u' | 'U' | 'd' | 'D' | 'n' | 'N' | 'v' | 'm' => {}
            _ => return None,
        }
    }
    (!text.contains('\0')).then_some(text)
}

/// Splits as the Desktop Entry Specification says, and takes the single
/// quotes some entries use. A quote left open is an error.
fn words(exec: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut characters = exec.chars();
    while let Some(character) = characters.next() {
        match character {
            ' ' | '\t' | '\n' | '\r' => words.extend(word.take()),
            '"' => {
                let word = word.get_or_insert_default();
                loop {
                    match characters.next()? {
                        '"' => break,
                        '\\' => match characters.next()? {
                            escaped @ ('"' | '`' | '$' | '\\') => word.push(escaped),
                            other => word.extend(['\\', other]),
                        },
                        other => word.push(other),
                    }
                }
            }
            '\'' => {
                let word = word.get_or_insert_default();
                loop {
                    match characters.next()? {
                        '\'' => break,
                        other => word.push(other),
                    }
                }
            }
            '\\' => word.get_or_insert_default().push(characters.next()?),
            other => word.get_or_insert_default().push(other),
        }
    }
    words.extend(word);
    Some(words)
}

/// Whether the command only asks another process.
pub(super) fn forwards(arguments: &[String]) -> bool {
    let program = |word: &String| word.rsplit('/').next().unwrap_or_default().to_string();
    // `env NAME=value … program` runs the program.
    let first = arguments.first().map(program).unwrap_or_default();
    let named = if first == "env" {
        arguments[1..]
            .iter()
            .find(|word| !word.contains('=') && !word.starts_with('-'))
            .map(program)
            .unwrap_or_default()
    } else {
        first
    };
    FORWARDERS.contains(&named.as_str())
}

/// How systemd writes a name inside a unit's name (systemd.unit(5)).
pub(super) fn escaped(name: &str) -> String {
    let mut text = String::with_capacity(name.len());
    for (index, byte) in name.bytes().enumerate() {
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b':' | b'_')
            || (byte == b'.' && index > 0)
        {
            text.push(byte.into());
        } else {
            text.push_str(&format!("\\x{byte:02x}"));
        }
    }
    text
}

/// What an app's units are called. `of`: the app's ID where its packaging
/// names it, else its desktop entry's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Units {
    pub(super) kind: AppKind,
    name: String,
}

impl Units {
    pub(super) fn native(id: &str) -> Self {
        Self {
            kind: AppKind::Native,
            name: escaped(id),
        }
    }

    pub(super) fn flatpak(id: &str) -> Self {
        Self {
            kind: AppKind::Flatpak,
            name: format!("app-flatpak-{}-", escaped(id)),
        }
    }

    pub(super) fn snap(instance: &str, app: &str) -> Option<Self> {
        let fits = |text: &str| {
            !text.is_empty()
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        };
        (fits(instance) && fits(app)).then(|| Self {
            kind: AppKind::Snap,
            name: format!("snap.{instance}.{app}-"),
        })
    }

    /// The drop-in directory for every scope the packaging makes for the app.
    pub(super) fn drop_in(&self) -> Option<String> {
        (self.kind != AppKind::Native).then(|| format!("{}.scope.d", self.name))
    }

    /// Whether a unit is one of the app's: a scope of its packaging, or one a
    /// desktop made for it (`app-<launcher>-<id>-<random>.scope`,
    /// `app-<id>@<random>.service`).
    pub(super) fn owns(&self, unit: &str) -> bool {
        if self.kind != AppKind::Native {
            return unit.starts_with(&self.name) && unit.ends_with(".scope");
        }
        let Some(rest) = unit
            .strip_suffix(".scope")
            .or_else(|| unit.strip_suffix(".service"))
            .and_then(|unit| unit.strip_prefix("app-"))
        else {
            return false;
        };
        let named = |rest: &str| {
            rest.strip_prefix(&self.name)
                .is_some_and(|end| end.is_empty() || end.starts_with(['-', '@']))
        };
        named(rest) || rest.split_once('-').is_some_and(|(_, rest)| named(rest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(exec: &str) -> Option<Vec<String>> {
        arguments(
            exec,
            &Fields {
                name: "An app",
                icon: Some("app-icon"),
                file: "/usr/share/applications/app.desktop",
            },
        )
    }

    #[test]
    fn exec_becomes_arguments_without_a_shell() {
        for (exec, expected) in [
            ("app %U", vec!["app"]),
            (
                "app --new-window %u --flag",
                vec!["app", "--new-window", "--flag"],
            ),
            (
                r#""/opt/An App/app" "a \"b\" \$HOME \\" x"#,
                vec!["/opt/An App/app", r#"a "b" $HOME \"#, "x"],
            ),
            ("app 'one word' a\\ b", vec!["app", "one word", "a b"]),
            // Nothing is expanded, run or redirected.
            (
                "app $HOME `id` $(id) ; rm > x",
                vec!["app", "$HOME", "`id`", "$(id)", ";", "rm", ">", "x"],
            ),
            ("app %i %c", vec!["app", "--icon", "app-icon", "An app"]),
            ("app 100%% --file=%f", vec!["app", "100%", "--file="]),
            (
                "env A=b /snap/bin/app %U",
                vec!["env", "A=b", "/snap/bin/app"],
            ),
        ] {
            assert_eq!(read(exec).unwrap(), expected, "{exec}");
        }
        for bad in [
            "",
            "   ",
            "%U",
            "app \"open",
            "app 'open",
            "app \\",
            "app %x",
            "app %",
            "A=b app",
        ] {
            assert_eq!(read(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_command_that_asks_another_process_is_known() {
        let forwards = |exec| forwards(&read(exec).unwrap());
        for exec in [
            "gapplication launch org.example.App",
            "/usr/bin/xdg-open https://example.com",
            "env A=b gtk-launch app",
        ] {
            assert!(forwards(exec), "{exec}");
        }
        assert!(!forwards("env A=b /usr/bin/app"));
        assert!(!forwards("/usr/bin/flatpak run org.example.App"));
    }

    #[test]
    fn units_are_known_by_their_packagings_names() {
        let native = Units::native("google-chrome");
        for unit in [
            r"app-gnome-google\x2dchrome-9742.scope",
            r"app-google\x2dchrome@0123abcd.service",
            r"app-google\x2dchrome-9742.scope",
            r"app-mastervpn-google\x2dchrome-0123abcd.service",
        ] {
            assert!(native.owns(unit), "{unit}");
        }
        for unit in [
            r"app-gnome-google\x2dchrome\x2dbeta-9742.scope",
            "app-gnome-chrome-9742.scope",
            r"google\x2dchrome.service",
            r"app-google\x2dchrome.slice",
        ] {
            assert!(!native.owns(unit), "{unit}");
        }
        assert_eq!(native.drop_in(), None);

        let flatpak = Units::flatpak("org.example.My-App");
        assert!(flatpak.owns(r"app-flatpak-org.example.My\x2dApp-4242.scope"));
        assert!(!flatpak.owns("app-flatpak-org.example.My-4242.scope"));
        assert_eq!(
            flatpak.drop_in().unwrap(),
            r"app-flatpak-org.example.My\x2dApp-.scope.d"
        );

        let snap = Units::snap("a-snap", "app").unwrap();
        assert!(snap.owns("snap.a-snap.app-4706fe54-7802-4808-aa7e-ae8b567239e0.scope"));
        assert!(!snap.owns("snap.a-snap.apple-4706fe54.scope"));
        assert_eq!(snap.drop_in().unwrap(), "snap.a-snap.app-.scope.d");
        assert_eq!(Units::snap("../a", "app"), None);
        assert_eq!(escaped(".a/b"), r"\x2ea\x2fb");
    }
}
