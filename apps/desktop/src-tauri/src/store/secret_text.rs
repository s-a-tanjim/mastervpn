//! The form secrets take in the credential store: one line of printable
//! ASCII. gnome-keyring keeps a keyring without a password as an INI-like text
//! file and writes values into it as they are, so a profile's own lines would
//! be read back as entries of that file.
use base64::{Engine, engine::general_purpose::STANDARD};
use zeroize::Zeroizing;

/// The number is the version of the form. No older value can be taken for
/// one: those are whole profiles, which need more than one line, and JSON.
pub(super) const PREFIX: &str = "pyxis1:";

pub(super) fn encode(secret: &str) -> Zeroizing<String> {
    let length = PREFIX.len() + secret.len().div_ceil(3) * 4;
    // Sized first: growing would leave a copy behind.
    let mut text = Zeroizing::new(String::with_capacity(length));
    text.push_str(PREFIX);
    STANDARD.encode_string(secret, &mut text);
    text
}

/// `None` for a value stored as it was, before this form.
pub(super) fn decode(stored: &str) -> Option<Zeroizing<String>> {
    let mut bytes = Zeroizing::new(STANDARD.decode(stored.strip_prefix(PREFIX)?).ok()?);
    match String::from_utf8(std::mem::take(&mut *bytes)) {
        Ok(secret) => Some(Zeroizing::new(secret)),
        Err(error) => {
            drop(Zeroizing::new(error.into_bytes()));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_text_becomes_one_printable_line_and_comes_back() {
        for secret in [
            "",
            "[Interface]\nPrivateKey = a=\n\n[Peer]\nPublicKey = b=\n",
            "client\r\ndev tun\r\n<ca>\r\n",
            " \t\0\u{1b}[0m\u{7f}\\n trailing ",
            "пароль 密码 🔑 \u{202e}",
            "pyxis1:cHl4aXMxOg==",
        ] {
            let stored = encode(secret);
            assert!(stored.bytes().all(|byte| byte.is_ascii_graphic()));
            assert_eq!(
                stored.len(),
                PREFIX.len() + secret.len().div_ceil(3) * 4,
                "sized exactly"
            );
            assert_eq!(decode(&stored).unwrap().as_str(), secret);
        }
    }

    #[test]
    fn values_stored_before_this_form_are_never_taken_for_it() {
        for old in [
            "",
            "[Interface]\nPrivateKey = a=\n",
            "# pyxis1:\nclient\n",
            r#"{"username":"pyxis1:","password":"pyxis1:AAAA"}"#,
            // Starting like the new form is not enough.
            "pyxis1:AAAA\n[Interface]\n",
            "pyxis1:not base64",
            "pyxis1:AAA",
            "pyxis1:/w==",
            "pyxis2:AAAA",
        ] {
            assert!(decode(old).is_none(), "{old}");
        }
    }
}
