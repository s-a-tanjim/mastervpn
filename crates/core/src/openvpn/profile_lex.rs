use super::invalid;
use crate::config::ImportError;
use zeroize::Zeroizing;

/// A bounded line grammar. Canonical output is regenerated; raw text never goes
/// to an engine. Escaped newlines, joined quoted/unquoted tokens, and ambiguous
/// escapes are refused rather than assigned another parser's interpretation.
pub(super) fn tokens(line: &str, number: usize) -> Result<Vec<Zeroizing<String>>, ImportError> {
    if line.len() > 16_384 {
        return Err(invalid(number, "This directive is too long."));
    }
    let mut input = line.chars().peekable();
    let mut output = Vec::new();
    while input.peek().is_some() {
        while input.peek().is_some_and(|c| matches!(c, ' ' | '\t')) {
            input.next();
        }
        let Some(first) = input.next() else {
            break;
        };
        if matches!(first, '#' | ';') {
            break;
        }
        if output.len() == 8 {
            return Err(invalid(number, "Too many arguments."));
        }
        let mut token = Zeroizing::new(String::with_capacity(line.len()));
        let quote = matches!(first, '\'' | '"').then_some(first);
        let mut closed = quote.is_none();
        let mut current = if quote.is_some() {
            input.next()
        } else {
            Some(first)
        };
        while let Some(c) = current {
            if Some(c) == quote {
                closed = true;
                break;
            }
            if quote.is_none() && matches!(c, ' ' | '\t') {
                break;
            }
            if c == '\\' {
                let next = input
                    .next()
                    .ok_or_else(|| invalid(number, "Incomplete escape."))?;
                if !matches!(next, '\\' | '\'' | '"' | ' ' | '\t' | '#' | ';') {
                    return Err(invalid(number, "Unsupported escape."));
                }
                token.push(next);
            } else {
                if quote.is_none() && matches!(c, '\'' | '"') {
                    return Err(invalid(number, "Quote a whole argument."));
                }
                token.push(c);
            }
            current = input.next();
        }
        if !closed
            || (quote.is_some()
                && input
                    .peek()
                    .is_some_and(|c| !matches!(c, ' ' | '\t' | '#' | ';')))
        {
            return Err(invalid(number, "Unclosed or joined quoted argument."));
        }
        if token.is_empty() || token.len() > 4096 {
            return Err(invalid(number, "Empty or oversized argument."));
        }
        output.push(token);
    }
    Ok(output)
}

pub(super) fn quote(value: &str, output: &mut String) {
    output.push('"');
    for c in value.chars() {
        if matches!(c, '\\' | '"') {
            output.push('\\');
        }
        output.push(c);
    }
    output.push('"');
}
