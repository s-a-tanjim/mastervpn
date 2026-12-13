//! Every command in `generate_handler!` must be in the build manifest and the
//! main capability, or the window gets "not allowed by ACL" at runtime.

fn handler_commands() -> Vec<String> {
    let source = include_str!("../src/lib.rs");
    let start =
        source.find("generate_handler![").expect("handler list") + "generate_handler![".len();
    let end = start + source[start..].find(']').expect("handler list end");
    source[start..end]
        .split(',')
        .map(|entry| entry.trim().rsplit("::").next().unwrap().to_string())
        .filter(|name| !name.is_empty())
        .collect()
}

#[test]
fn every_handler_command_is_allowed() {
    let manifest = include_str!("../build.rs");
    let capability: serde_json::Value =
        serde_json::from_str(include_str!("../capabilities/main.json")).unwrap();
    let permissions: Vec<&str> = capability["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .collect();
    let commands = handler_commands();
    assert!(commands.len() > 10, "parsed {commands:?}");
    for command in commands {
        assert!(
            manifest.contains(&format!("\"{command}\"")),
            "{command} missing from build.rs app manifest"
        );
        let permission = format!("allow-{}", command.replace('_', "-"));
        assert!(
            permissions.contains(&permission.as_str()),
            "{permission} missing from capabilities/main.json"
        );
    }
}
