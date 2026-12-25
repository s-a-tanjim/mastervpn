//! Keeps `include/mastervpn_mobile.h` in step with `ios.rs`, which only an iOS
//! build compiles: the same functions and the same callbacks in the same order.
//! Types are compared by eye.
const HEADER: &str = include_str!("../include/mastervpn_mobile.h");
const EXPORTS: &str = include_str!("ios.rs");

fn identifier(text: &str) -> &str {
    let end = text.find(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    &text[..end.unwrap_or(text.len())]
}

/// The identifiers right after each `mark`.
fn after<'a>(text: &'a str, mark: &str) -> Vec<&'a str> {
    text.split(mark).skip(1).map(identifier).collect()
}

#[test]
fn the_header_declares_every_export() {
    let code = |text: &'static str| text.lines().filter(|line| !line.trim().starts_with("//"));
    let mut declared: Vec<_> = code(HEADER)
        .flat_map(|line| after(line, " mastervpn_"))
        .collect();
    let mut exported: Vec<_> = code(EXPORTS)
        .flat_map(|line| after(line, "extern \"C\" fn mastervpn_"))
        .collect();
    declared.sort_unstable();
    exported.sort_unstable();
    assert!(!declared.is_empty());
    assert_eq!(declared, exported);
}

#[test]
fn the_callbacks_have_one_order() {
    let fields: Vec<_> = EXPORTS
        .lines()
        .filter_map(|line| line.trim().split_once(": extern \"C\" fn("))
        .map(|(name, _)| name)
        .collect();
    assert!(!fields.is_empty());
    assert_eq!(after(HEADER, "(*_Nonnull "), fields);
}
