//! Keeps every window on the app's own pages: whatever a link, a dropped file
//! or a script asks for, no other address loads where the commands are.
use tauri::{Manager, Runtime, Url, plugin::TauriPlugin};

/// As the system's web view names the bundled pages.
const OWN_ORIGIN: &str = if cfg!(any(windows, target_os = "android")) {
    "http://tauri.localhost"
} else {
    "tauri://localhost"
};

/// A plugin, so that a window opened later is kept as well.
pub(super) fn guard<R: Runtime>() -> TauriPlugin<R> {
    tauri::plugin::Builder::new("navigation")
        .on_navigation(|webview, url| {
            is_own_page(url, development_server(webview.config()).as_ref())
        })
        .build()
}

/// Where `tauri dev` serves the pages; never in a release.
fn development_server(config: &tauri::Config) -> Option<Url> {
    (cfg!(debug_assertions) && tauri::is_dev())
        .then(|| config.build.dev_url.clone())
        .flatten()
}

fn is_own_page(url: &Url, development_server: Option<&Url>) -> bool {
    let origin = |url: &Url| {
        (
            url.scheme().to_owned(),
            url.host_str().map(str::to_owned),
            url.port_or_known_default(),
        )
    };
    let has_no_login = url.username().is_empty() && url.password().is_none();
    let own = Url::parse(OWN_ORIGIN).ok();
    has_no_login
        && [own.as_ref(), development_server]
            .into_iter()
            .flatten()
            .any(|allowed| origin(allowed) == origin(url))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tauri::plugin::Plugin;

    const FOREIGN: [&str; 14] = [
        "https://example.com/",
        "http://127.0.0.1:1421/",
        "http://localhost/",
        "https://tauri.localhost/",
        "http://tauri.localhost:8080/",
        "http://tauri.localhost.example.com/",
        "http://user@tauri.localhost/",
        "tauri://localhost.example.com/",
        "tauri://user@localhost/",
        "file:///etc/hosts",
        "data:text/html,hello",
        "blob:tauri://localhost/1",
        "about:blank",
        "javascript:alert(1)",
    ];

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap()
    }

    #[test]
    fn only_the_apps_own_pages_load() {
        for path in ["", "/", "/index.html", "/#top"] {
            assert!(is_own_page(&url(&format!("{OWN_ORIGIN}{path}")), None));
        }
        let server = url("http://127.0.0.1:1420");
        for foreign in FOREIGN {
            assert!(!is_own_page(&url(foreign), None), "{foreign}");
            assert!(!is_own_page(&url(foreign), Some(&server)), "{foreign}");
        }
        assert!(!is_own_page(&server, None));
        assert!(is_own_page(&url("http://127.0.0.1:1420/a"), Some(&server)));
    }

    #[test]
    fn the_guard_holds_for_every_window() {
        let app = tauri::test::mock_app();
        let mut guard = guard();
        for label in ["main", "rebuilt"] {
            let window =
                tauri::WebviewWindowBuilder::new(&app, label, tauri::WebviewUrl::default())
                    .build()
                    .unwrap();
            let webview: &tauri::Webview<_> = window.as_ref();
            assert!(guard.on_navigation(webview, &url(OWN_ORIGIN)));
            for foreign in FOREIGN {
                assert!(!guard.on_navigation(webview, &url(foreign)), "{foreign}");
            }
        }
    }
}
