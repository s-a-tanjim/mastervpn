//! Whether a Windows WLAN profile checks the server of an enterprise sign-in.
//! The schemas are Microsoft's `EapTlsConnectionPropertiesV1`,
//! `MsPeapConnectionPropertiesV1` and `EapTtlsConnectionPropertiesV1`.

/// `EapMethod/Type` of EAP-TLS, EAP-TTLS and PEAP.
const TLS: &str = "13";
const TTLS: &str = "21";
const PEAP: &str = "25";

const HOST: &str = "WLANProfile/MSM/security/OneX/EAPConfig/EapHostConfig";

/// Whether the sign-in goes only to a named server with a certificate of a
/// given authority, without asking the user about any other. What cannot be
/// read, a binary configuration included, checks nothing.
pub(super) fn checks_server(profile: &str) -> bool {
    let Some(elements) = elements(profile) else {
        return false;
    };
    let values = |path: &str| -> Vec<&str> {
        let path = format!("{HOST}/{path}");
        elements
            .iter()
            .filter(|(at, _)| *at == path)
            .map(|(_, value)| value.as_str())
            .collect()
    };
    let on = |path: &str| {
        let values = values(path);
        !values.is_empty() && values.iter().all(|value| matches!(*value, "true" | "1"))
    };
    let some = |path: &str| {
        let values = values(path);
        !values.is_empty()
            && values
                .iter()
                .all(|value| value.contains(|letter: char| letter.is_alphanumeric()))
    };
    let microsoft = |extensions: &str| {
        const TYPE: &str = "Config/Eap/EapType";
        on(&format!("{TYPE}{extensions}/PerformServerValidation"))
            && on(&format!("{TYPE}{extensions}/AcceptServerName"))
            && on(&format!(
                "{TYPE}/ServerValidation/DisableUserPromptForServerValidation"
            ))
            && some(&format!("{TYPE}/ServerValidation/ServerNames"))
            && some(&format!("{TYPE}/ServerValidation/TrustedRootCA"))
    };
    match values("EapMethod/Type")[..] {
        [TLS] => microsoft(""),
        [PEAP] => microsoft("/PeapExtensions"),
        [TTLS] => {
            const CHECK: &str = "Config/EapTtls/ServerValidation";
            on(&format!("{CHECK}/DisablePrompt"))
                && some(&format!("{CHECK}/ServerNames"))
                && some(&format!("{CHECK}/TrustedRootCAHash"))
        }
        _ => false,
    }
}

/// Every element's path, by names without their prefixes, and the text
/// directly in it. `None` for what is not plain nested elements.
fn elements(xml: &str) -> Option<Vec<(String, String)>> {
    let mut found: Vec<(String, String)> = Vec::new();
    // The open elements: where each is in `found`, and its name as written.
    let mut open: Vec<(usize, &str)> = Vec::new();
    let mut rest = xml.trim_start_matches('\u{feff}');
    while let Some(start) = rest.find('<') {
        let (text, tag) = rest.split_at(start);
        if let Some((at, _)) = open.last() {
            found[*at].1.push_str(text);
        }
        let end = tag_end(tag)?;
        let inside = &tag[1..end];
        rest = &tag[end + 1..];
        if inside.starts_with('?') {
            continue;
        }
        // Comments, CDATA and document types are not in what Windows returns.
        if inside.starts_with('!') {
            return None;
        }
        if let Some(name) = inside.strip_prefix('/') {
            let (at, opened) = open.pop()?;
            if opened != name.trim_end() {
                return None;
            }
            found[at].1 = found[at].1.trim().to_owned();
            continue;
        }
        let empty = inside.ends_with('/');
        let name = inside
            .split(|letter: char| letter.is_whitespace() || letter == '/')
            .next()
            .filter(|name| !name.is_empty())?;
        let local = name.rsplit(':').next()?;
        let path = match open.last() {
            Some((at, _)) => format!("{}/{local}", found[*at].0),
            None => local.to_owned(),
        };
        found.push((path, String::new()));
        if !empty {
            open.push((found.len() - 1, name));
        }
    }
    open.is_empty().then_some(found)
}

/// Where the tag at the start of `tag` ends; `>` may stand in an attribute.
fn tag_end(tag: &str) -> Option<usize> {
    let mut quote = None;
    tag.char_indices()
        .find(|(_, letter)| {
            match (quote, *letter) {
                (None, '"' | '\'') => quote = Some(*letter),
                (Some(open), letter) if open == letter => quote = None,
                _ => {}
            }
            quote.is_none() && *letter == '>'
        })
        .map(|(at, _)| at)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(method: &str, config: &str) -> String {
        format!(
            r#"<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>Office</name>
  <MSM><security>
    <OneX xmlns="http://www.microsoft.com/networking/OneX/v1"><EAPConfig>
      <EapHostConfig xmlns="http://www.microsoft.com/provisioning/EapHostConfig">
        <EapMethod><Type xmlns="http://www.microsoft.com/provisioning/EapCommon">{method}</Type></EapMethod>
        {config}
      </EapHostConfig>
    </EAPConfig></OneX>
  </security></MSM>
</WLANProfile>"#
        )
    }

    const VALIDATION: &str = "<ServerValidation>\
        <DisableUserPromptForServerValidation>true</DisableUserPromptForServerValidation>\
        <ServerNames>radius.example.com</ServerNames>\
        <TrustedRootCA>00 11 22 </TrustedRootCA><TrustedRootCA>33 44 55 </TrustedRootCA>\
        </ServerValidation>";
    const SWITCHES: &str = r#"<PerformServerValidation xmlns="urn:v2">true</PerformServerValidation>
        <AcceptServerName xmlns="urn:v2">true</AcceptServerName>"#;

    fn peap(validation: &str, switches: &str) -> String {
        profile(
            PEAP,
            &format!(
                "<Config><Eap><Type>25</Type><EapType>{validation}\
                 <FastReconnect>true</FastReconnect>\
                 <Eap><Type>26</Type><EapType><UseWinLogonCredentials>false\
                 </UseWinLogonCredentials></EapType></Eap>\
                 <PeapExtensions>{switches}</PeapExtensions></EapType></Eap></Config>"
            ),
        )
    }

    fn ttls(validation: &str) -> String {
        let config = format!(
            "<Config><EapTtls><ServerValidation>{validation}</ServerValidation></EapTtls></Config>"
        );
        profile(TTLS, &config)
    }

    #[test]
    fn a_profile_that_names_server_and_authority_checks_it() {
        assert!(checks_server(&peap(VALIDATION, SWITCHES)));
        let tls = |config: &str| {
            profile(
                TLS,
                &format!(
                    "<c:Config xmlns:c='urn:c'><b:Eap><b:Type>13</b:Type><EapType>{config}</EapType></b:Eap></c:Config>"
                ),
            )
        };
        assert!(checks_server(&tls(&format!("{VALIDATION}{SWITCHES}"))));
        assert!(!checks_server(&tls(VALIDATION)));
        let names = "<ServerNames>radius.example.com</ServerNames>";
        let hash = "<TrustedRootCAHash>00 11</TrustedRootCAHash>";
        let quiet = "<DisablePrompt>true</DisablePrompt>";
        assert!(checks_server(&ttls(&format!("{names}{hash}{quiet}"))));
        for missing in [
            format!("{names}{hash}"),
            format!("{names}{quiet}"),
            format!("{hash}{quiet}"),
        ] {
            assert!(!checks_server(&ttls(&missing)), "{missing}");
        }
    }

    #[test]
    fn anything_less_checks_nothing() {
        for (from, to) in [
            ("radius.example.com", ""),
            ("radius.example.com", ".*"),
            (
                "<TrustedRootCA>33 44 55 </TrustedRootCA>",
                "<TrustedRootCA/>",
            ),
            (">true<", ">false<"),
            ("DisableUserPromptForServerValidation", "Other"),
            ("ServerNames", "Other"),
            ("TrustedRootCA", "Other"),
        ] {
            let validation = VALIDATION.replace(from, to);
            assert_ne!(validation, VALIDATION);
            assert!(!checks_server(&peap(&validation, SWITCHES)), "{from}");
        }
        assert!(!checks_server(&peap("", SWITCHES)));
        assert!(!checks_server(&peap(VALIDATION, "")));
        for switch in ["PerformServerValidation", "AcceptServerName"] {
            let off = SWITCHES.replace(
                &format!("<{switch} xmlns=\"urn:v2\">true"),
                &format!("<{switch} xmlns=\"urn:v2\">false"),
            );
            assert_ne!(off, SWITCHES);
            assert!(!checks_server(&peap(VALIDATION, &off)), "{switch}");
        }
        // Checks of the sign-in inside the tunnel say nothing about its server.
        let inner = format!("<Eap><EapType>{VALIDATION}{SWITCHES}</EapType></Eap>");
        assert!(!checks_server(&peap(&inner, SWITCHES)));
        // Another vendor's method, a binary configuration, no sign-in at all.
        assert!(!checks_server(
            &peap(VALIDATION, SWITCHES).replace(">25</Type></EapMethod>", ">43</Type></EapMethod>")
        ));
        assert!(!checks_server(&profile(
            PEAP,
            "<ConfigBlob>0102</ConfigBlob>"
        )));
        assert!(!checks_server("<WLANProfile></WLANProfile>"));
    }

    #[test]
    fn text_that_is_not_plain_elements_checks_nothing() {
        let good = peap(VALIDATION, SWITCHES);
        for end in (0..good.len()).filter(|end| good.is_char_boundary(*end)) {
            assert!(!checks_server(&good[..end]), "{end}");
        }
        for (from, to) in [
            ("<FastReconnect>", "<!-- > --><FastReconnect>"),
            ("<FastReconnect>", "<![CDATA[x]]><FastReconnect>"),
            ("</FastReconnect>", "</Other>"),
            ("</FastReconnect>", ""),
        ] {
            assert!(!checks_server(&good.replace(from, to)), "{to}");
        }
        assert!(checks_server(&good.replace("<Config>", "<Config a='>'>")));
    }
}
