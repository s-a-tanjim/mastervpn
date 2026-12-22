//! Text that comes from other programs, made safe to show and log.

/// `text` for a menu or the window: without control and bidirectional
/// characters, at most `limit` characters.
pub fn printable(text: &str, limit: usize) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(*c, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(limit)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::printable;

    #[test]
    fn drops_invisible_control_characters_and_bounds_the_length() {
        assert_eq!(printable("Ho\u{202e}me\n\u{0}", 60), "Home");
        assert_eq!(printable("abcdef", 3), "abc");
    }
}
