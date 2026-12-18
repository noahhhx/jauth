//! The Cisco aggregate-auth-v2 XML messages.

use crate::java;
use roxmltree::{Document, Node, ParsingOptions};
use std::borrow::Cow;

/// How a failure maps onto an exit code in `connect`.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// `AuthProtocolException`.
    Protocol,
    /// Any other runtime exception (Java `StringIndexOutOfBoundsException`).
    Unexpected,
}

#[derive(Debug, PartialEq, Eq)]
pub struct AuthRequest {
    pub login_url: String,
    pub token_cookie_name: String,
    pub opaque_xml: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct AuthComplete {
    pub session_token: String,
    pub server_cert_hash: String,
}

/// StAX `writeCharacters`: only `&`, `<` and `>` are escaped.
fn escape_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The hand-rolled `escape` used by the auth-reply, which also covers quotes.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

pub fn encode_auth_init(host: &str, group_access_url: &str, ac_version: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <config-auth client=\"vpn\" type=\"init\" aggregate-auth-version=\"2\">\
         <version who=\"vpn\">{}</version>\
         <device-id>linux-64</device-id>\
         <group-select>{}</group-select>\
         <group-access>{}</group-access>\
         <capabilities><auth-method>single-sign-on-v2</auth-method></capabilities>\
         </config-auth>",
        escape_text(ac_version),
        escape_text(host),
        escape_text(group_access_url),
    )
}

/// The opaque block is spliced in verbatim; Cisco rejects the reply if it changes at all.
pub fn encode_auth_reply(
    ac_version: &str,
    hostname: &str,
    opaque_xml: &str,
    sso_token: &str,
) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <config-auth client=\"vpn\" type=\"auth-reply\" aggregate-auth-version=\"2\">\n\
         \x20 <version who=\"vpn\">{}</version>\n\
         \x20 <device-id computer-name=\"{}\">linux-64</device-id>\n\
         \x20 <session-token/>\n\
         \x20 <session-id/>\n\
         \x20 {opaque_xml}\n\
         \x20 <auth><sso-token>{}</sso-token></auth>\n\
         </config-auth>\n",
        escape(ac_version),
        escape(hostname),
        escape(sso_token),
    )
}

/// Byte-range extraction of `<opaque ...>...</opaque>`. `Err` is the Java
/// `StringIndexOutOfBoundsException` for a `<opaque` at the very end of the input.
fn extract_opaque_verbatim(xml: &[u8]) -> Result<Option<String>, Error> {
    let s = String::from_utf8_lossy(xml);
    let Some(start) = index_of_opaque_open(&s)? else {
        return Ok(None);
    };
    let Some(open_end) = s[start..].find('>').map(|i| start + i) else {
        return Ok(None);
    };
    if s.as_bytes()[open_end - 1] == b'/' {
        return Ok(Some(s[start..=open_end].to_owned()));
    }
    const CLOSE: &str = "</opaque>";
    let Some(close) = s[open_end..].find(CLOSE).map(|i| open_end + i) else {
        return Ok(None);
    };
    Ok(Some(s[start..close + CLOSE.len()].to_owned()))
}

fn index_of_opaque_open(s: &str) -> Result<Option<usize>, Error> {
    const OPEN: &str = "<opaque";
    let mut from = 0;
    while let Some(i) = s[from..].find(OPEN) {
        let hit = from + i;
        let next = *s
            .as_bytes()
            .get(hit + OPEN.len())
            .ok_or(Error::Unexpected)?;
        if matches!(next, b' ' | b'\t' | b'\n' | b'\r' | b'/' | b'>') {
            return Ok(Some(hit));
        }
        from = hit + 1;
    }
    Ok(None)
}

/// What the Java parser would be handed: valid UTF-8 with a supported XML declaration, and the
/// DOCTYPE (tolerated there, but never expanded) removed.
fn prepare(xml: &[u8]) -> Result<Cow<'_, str>, Error> {
    let xml = xml.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(xml);
    let text = std::str::from_utf8(xml).map_err(|_| Error::Protocol)?;
    if !xml_declaration_is_supported(text) {
        return Err(Error::Protocol);
    }
    Ok(without_doctype(text))
}

/// Entities declared in a DOCTYPE are never expanded by the Java parser, so a reference to one
/// is an error. Dropping the DOCTYPE and refusing DTDs gives the same outcome.
fn parse(text: &str) -> Result<Document<'_>, Error> {
    Document::parse_with_options(text, ParsingOptions::default()).map_err(|_| Error::Protocol)
}

/// Removes a DOCTYPE declaration from the prolog. Anything unexpected leaves the text alone.
fn without_doctype(text: &str) -> Cow<'_, str> {
    let mut i = 0;
    loop {
        i += text[i..].len() - text[i..].trim_start().len();
        let rest = &text[i..];
        if rest.starts_with("<?") {
            match rest.find("?>") {
                Some(n) => i += n + 2,
                None => return Cow::Borrowed(text),
            }
        } else if let Some(comment) = rest.strip_prefix("<!--") {
            match comment.find("-->") {
                Some(n) => i += 4 + n + 3,
                None => return Cow::Borrowed(text),
            }
        } else if rest.starts_with("<!DOCTYPE") {
            return match doctype_end(rest) {
                Some(n) => Cow::Owned(format!("{}{}", &text[..i], &text[i + n..])),
                None => Cow::Borrowed(text),
            };
        } else {
            return Cow::Borrowed(text);
        }
    }
}

/// Length of the DOCTYPE declaration at the start of `s`, honouring quotes, the internal subset
/// and comments or PIs inside it.
fn doctype_end(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let (mut i, mut depth, mut quote) = (0, 0, None);
    while i < b.len() {
        match (quote, b[i]) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, b'"' | b'\'') => quote = Some(b[i]),
            (None, b'[') => depth += 1,
            (None, b']') => depth -= 1,
            (None, b'>') if depth == 0 => return Some(i + 1),
            (None, b'<') if s[i..].starts_with("<!--") => i += 3 + s[i + 4..].find("-->")? + 3,
            (None, b'<') if s[i..].starts_with("<?") => i += 1 + s[i + 2..].find("?>")? + 2,
            _ => {}
        }
        i += 1;
    }
    None
}

/// Xerces only accepts XML 1.0 and 1.1, and `standalone` must be `yes` or `no`.
fn xml_declaration_is_supported(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("<?xml") else {
        return true;
    };
    let Some(decl) = rest
        .split("?>")
        .next()
        .filter(|d| d.starts_with(char::is_whitespace))
    else {
        return true;
    };
    let pseudo_attribute = |name: &str| {
        let after = &decl[decl.find(name)? + name.len()..];
        let after = after.trim_start().strip_prefix('=')?.trim_start();
        let quote = after.chars().next().filter(|q| matches!(q, '"' | '\''))?;
        after[1..].split(quote).next()
    };
    matches!(pseudo_attribute("version"), Some("1.0" | "1.1"))
        && pseudo_attribute("standalone").is_none_or(|v| matches!(v, "yes" | "no"))
}

/// StAX `getElementText`: a child element is an error, comments and PIs are skipped.
fn element_text(node: Node) -> Result<String, Error> {
    let mut out = String::new();
    for child in node.children() {
        if child.is_element() {
            return Err(Error::Protocol);
        }
        if child.is_text() {
            out.push_str(child.text().unwrap_or_default());
        }
    }
    Ok(out)
}

fn attribute<'a>(node: Node<'a, '_>, local_name: &str) -> Option<&'a str> {
    node.attributes()
        .find(|a| a.name() == local_name)
        .map(|a| a.value())
}

pub fn parse_auth_request(xml: &[u8]) -> Result<AuthRequest, Error> {
    let opaque_xml = extract_opaque_verbatim(xml)?;
    let text = prepare(xml)?;
    let doc = parse(&text)?;

    let mut login_url = None;
    let mut cookie_name = None;
    let mut error = None;
    let mut response_type = None;
    let mut stack = vec![doc.root()];
    while let Some(node) = stack.pop() {
        if node.is_element() {
            match node.tag_name().name() {
                "config-auth" => response_type = attribute(node, "type").map(str::to_owned),
                "sso-v2-login" => login_url = Some(element_text(node)?),
                "sso-v2-login-final" => {
                    element_text(node)?;
                }
                "sso-v2-token-cookie-name" => cookie_name = Some(element_text(node)?),
                "error" => error = Some(element_text(node)?),
                "opaque" => continue,
                _ => {}
            }
        }
        // Children are visited in document order, so push them reversed.
        let before = stack.len();
        stack.extend(node.children().filter(|c| c.is_element() || c.is_root()));
        stack[before..].reverse();
    }

    if response_type
        .as_deref()
        .is_some_and(|t| t != "auth-request")
    {
        return Err(Error::Protocol);
    }
    if error.is_some() {
        return Err(Error::Protocol);
    }
    match (login_url, opaque_xml) {
        (Some(login_url), Some(opaque_xml)) => Ok(AuthRequest {
            login_url,
            token_cookie_name: cookie_name.unwrap_or_else(|| "webvpn".to_owned()),
            opaque_xml,
        }),
        _ => Err(Error::Protocol),
    }
}

pub fn parse_auth_complete(xml: &[u8]) -> Result<AuthComplete, Error> {
    let text = prepare(xml)?;
    let doc = parse(&text)?;

    let mut response_type = None;
    let mut session_token = None;
    let mut server_cert_hash: Option<String> = None;
    let mut error = None;
    let mut stack = vec![doc.root()];
    while let Some(node) = stack.pop() {
        if node.is_element() {
            match node.tag_name().name() {
                "config-auth" => response_type = attribute(node, "type").map(str::to_owned),
                "session-token" => session_token = Some(element_text(node)?),
                "server-cert-hash" if server_cert_hash.is_none() => {
                    server_cert_hash = Some(element_text(node)?);
                }
                "error" => error = Some(element_text(node)?),
                _ => {}
            }
        }
        let before = stack.len();
        stack.extend(node.children().filter(|c| c.is_element()));
        stack[before..].reverse();
    }

    if response_type.as_deref().is_some_and(|t| t != "complete") {
        return Err(Error::Protocol);
    }
    if error.is_some() {
        return Err(Error::Protocol);
    }
    match (session_token, server_cert_hash) {
        (Some(t), Some(h)) if !java::is_blank(&t) && !java::is_blank(&h) => Ok(AuthComplete {
            session_token: t,
            server_cert_hash: h,
        }),
        _ => Err(Error::Protocol),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
<opaque is-for="sg"><tunnel-group>tg</tunnel-group><auth-method>single-sign-on</auth-method></opaque>
<auth id="main"><title>Login</title>
<sso-v2-login>https://idp.example/login?x=1&amp;y=2</sso-v2-login>
<sso-v2-login-final>https://idp.example/done</sso-v2-login-final>
<sso-v2-token-cookie-name>acSamlv2Token</sso-v2-token-cookie-name>
</auth></config-auth>"#;

    #[test]
    fn auth_init_is_a_single_line_with_stax_escaping() {
        assert_eq!(
            encode_auth_init("h.example", "https://h.example/", "5.1.4.74"),
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><config-auth client=\"vpn\" type=\"init\" \
             aggregate-auth-version=\"2\"><version who=\"vpn\">5.1.4.74</version>\
             <device-id>linux-64</device-id><group-select>h.example</group-select>\
             <group-access>https://h.example/</group-access><capabilities>\
             <auth-method>single-sign-on-v2</auth-method></capabilities></config-auth>"
        );
    }

    #[test]
    fn auth_init_escapes_only_amp_lt_gt() {
        let xml = encode_auth_init("a&b<c>\"d'", "", "v");
        assert!(xml.contains("<group-select>a&amp;b&lt;c&gt;\"d'</group-select>"));
        assert!(xml.contains("<group-access></group-access>"));
    }

    #[test]
    fn auth_reply_layout_and_escaping() {
        let xml = encode_auth_reply("5.1", "ho\"st", "<opaque a='1'/>", "tok<&>'\"");
        assert_eq!(
            xml,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <config-auth client=\"vpn\" type=\"auth-reply\" aggregate-auth-version=\"2\">\n  \
             <version who=\"vpn\">5.1</version>\n  \
             <device-id computer-name=\"ho&quot;st\">linux-64</device-id>\n  \
             <session-token/>\n  \
             <session-id/>\n  \
             <opaque a='1'/>\n  \
             <auth><sso-token>tok&lt;&amp;&gt;&apos;&quot;</sso-token></auth>\n\
             </config-auth>\n"
        );
    }

    #[test]
    fn opaque_is_extracted_verbatim() {
        let opaque = extract_opaque_verbatim(REQUEST.as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(
            opaque,
            "<opaque is-for=\"sg\"><tunnel-group>tg</tunnel-group><auth-method>single-sign-on</auth-method></opaque>"
        );
    }

    #[test]
    fn opaque_forms() {
        let extract = |s: &str| extract_opaque_verbatim(s.as_bytes());
        assert_eq!(extract("<a><opaque/></a>"), Ok(Some("<opaque/>".into())));
        assert_eq!(
            extract("<a><opaque x='1' /></a>"),
            Ok(Some("<opaque x='1' />".into()))
        );
        assert_eq!(
            extract("<a><opaque\n></opaque></a>"),
            Ok(Some("<opaque\n></opaque>".into()))
        );
        // `/` before the first `>` wins even inside an attribute value.
        assert_eq!(
            extract("<opaque a=\"x/>y</opaque>"),
            Ok(Some("<opaque a=\"x/>".into()))
        );
        // the first `</opaque>` ends it, nested or not
        assert_eq!(
            extract("<opaque><opaque></opaque></opaque>"),
            Ok(Some("<opaque><opaque></opaque>".into()))
        );
    }

    #[test]
    fn opaque_misses() {
        let extract = |s: &str| extract_opaque_verbatim(s.as_bytes());
        assert_eq!(extract("<a/>"), Ok(None));
        assert_eq!(extract("<opaque-foo>x</opaque-foo>"), Ok(None));
        assert_eq!(extract("<opaque"), Err(Error::Unexpected));
        assert_eq!(extract("<opaque-x/><opaque"), Err(Error::Unexpected));
        assert_eq!(extract("<opaque a"), Ok(None));
        assert_eq!(extract("<opaque>never closed"), Ok(None));
    }

    #[test]
    fn parses_a_login_request() {
        let r = parse_auth_request(REQUEST.as_bytes()).unwrap();
        assert_eq!(r.login_url, "https://idp.example/login?x=1&y=2");
        assert_eq!(r.token_cookie_name, "acSamlv2Token");
        assert!(r.opaque_xml.starts_with("<opaque is-for=\"sg\">"));
    }

    #[test]
    fn cookie_name_defaults_to_webvpn() {
        let xml = "<config-auth type=\"auth-request\"><opaque/><sso-v2-login>u</sso-v2-login></config-auth>";
        assert_eq!(
            parse_auth_request(xml.as_bytes())
                .unwrap()
                .token_cookie_name,
            "webvpn"
        );
    }

    #[test]
    fn text_is_not_trimmed() {
        let xml = "<config-auth><opaque/><sso-v2-login> u </sso-v2-login></config-auth>";
        assert_eq!(parse_auth_request(xml.as_bytes()).unwrap().login_url, " u ");
    }

    #[test]
    fn element_text_handles_cdata_comments_and_pis() {
        let xml =
            "<c><opaque/><sso-v2-login>a<![CDATA[<b>]]><!-- x -->c<?pi z?>&#65;</sso-v2-login></c>";
        assert_eq!(
            parse_auth_request(xml.as_bytes()).unwrap().login_url,
            "a<b>cA"
        );
    }

    #[test]
    fn matched_element_with_a_child_is_a_protocol_error() {
        let xml = "<c><opaque/><sso-v2-login><b/></sso-v2-login></c>";
        assert_eq!(parse_auth_request(xml.as_bytes()), Err(Error::Protocol));
    }

    #[test]
    fn opaque_subtree_is_skipped() {
        let xml = "<c><opaque><error>e</error><sso-v2-login>no</sso-v2-login></opaque>\
                   <sso-v2-login>yes</sso-v2-login></c>";
        assert_eq!(parse_auth_request(xml.as_bytes()).unwrap().login_url, "yes");
    }

    #[test]
    fn last_value_wins_for_requests() {
        let xml = "<c><opaque/><sso-v2-login>a</sso-v2-login><sso-v2-login>b</sso-v2-login></c>";
        assert_eq!(parse_auth_request(xml.as_bytes()).unwrap().login_url, "b");
    }

    #[test]
    fn wrong_type_error_and_missing_pieces_are_protocol_errors() {
        for xml in [
            "<config-auth type=\"complete\"><opaque/><sso-v2-login>u</sso-v2-login></config-auth>",
            "<c><opaque/><sso-v2-login>u</sso-v2-login><error>e</error></c>",
            "<c><opaque/></c>",
            "<c><sso-v2-login>u</sso-v2-login></c>",
            "<c><opaque/><sso-v2-login>u</sso-v2-login>",
            "",
            "not xml",
        ] {
            assert_eq!(
                parse_auth_request(xml.as_bytes()),
                Err(Error::Protocol),
                "{xml}"
            );
        }
    }

    #[test]
    fn invalid_utf8_and_undeclared_prefixes_are_protocol_errors() {
        assert_eq!(
            parse_auth_request(b"<c><opaque/><sso-v2-login>\xff</sso-v2-login></c>"),
            Err(Error::Protocol)
        );
        assert_eq!(
            parse_auth_request(b"<c><opaque/><x:sso-v2-login>u</x:sso-v2-login></c>"),
            Err(Error::Protocol)
        );
    }

    #[test]
    fn namespaces_are_matched_by_local_name() {
        let xml = "<c xmlns:x=\"urn:x\"><opaque/><x:sso-v2-login>u</x:sso-v2-login></c>";
        assert_eq!(parse_auth_request(xml.as_bytes()).unwrap().login_url, "u");
    }

    #[test]
    fn truncated_opaque_at_end_of_input_is_unexpected() {
        assert_eq!(parse_auth_request(b"<a><opaque"), Err(Error::Unexpected));
    }

    const COMPLETE: &str = "<?xml version=\"1.0\"?><config-auth type=\"complete\"><session-token>tok</session-token>\
                            <config><vpn-base-config><server-cert-hash>AA:BB</server-cert-hash></vpn-base-config></config></config-auth>";

    #[test]
    fn parses_a_complete_response() {
        let c = parse_auth_complete(COMPLETE.as_bytes()).unwrap();
        assert_eq!(c.session_token, "tok");
        assert_eq!(c.server_cert_hash, "AA:BB");
    }

    #[test]
    fn complete_validation() {
        for xml in [
            "<config-auth type=\"auth-request\"><session-token>t</session-token><server-cert-hash>h</server-cert-hash></config-auth>",
            "<c><session-token>t</session-token><server-cert-hash>h</server-cert-hash><error>e</error></c>",
            "<c><session-token> \t</session-token><server-cert-hash>h</server-cert-hash></c>",
            "<c><session-token>t</session-token><server-cert-hash> </server-cert-hash></c>",
            "<c><server-cert-hash>h</server-cert-hash></c>",
            "<c><session-token>t</session-token></c>",
            "",
        ] {
            assert_eq!(
                parse_auth_complete(xml.as_bytes()),
                Err(Error::Protocol),
                "{xml}"
            );
        }
    }

    #[test]
    fn first_server_cert_hash_wins_and_later_ones_are_only_walked() {
        let xml = "<c><session-token>t</session-token><server-cert-hash>first</server-cert-hash>\
                   <server-cert-hash><b>child</b></server-cert-hash></c>";
        assert_eq!(
            parse_auth_complete(xml.as_bytes())
                .unwrap()
                .server_cert_hash,
            "first"
        );
    }

    #[test]
    fn nested_matches_inside_an_unread_duplicate_are_still_seen() {
        let xml = "<c><session-token>t</session-token><server-cert-hash>first</server-cert-hash>\
                   <server-cert-hash><error>boom</error></server-cert-hash></c>";
        assert_eq!(parse_auth_complete(xml.as_bytes()), Err(Error::Protocol));
    }

    #[test]
    fn last_session_token_wins() {
        let xml = "<c><session-token>a</session-token><session-token>b</session-token>\
                   <server-cert-hash>h</server-cert-hash></c>";
        assert_eq!(
            parse_auth_complete(xml.as_bytes()).unwrap().session_token,
            "b"
        );
    }

    const BODY: &str = "<c><opaque/><sso-v2-login>u</sso-v2-login></c>";

    #[test]
    fn xml_declaration_versions_follow_xerces() {
        for (decl, ok) in [
            ("<?xml version=\"1.0\"?>", true),
            (
                "<?xml version='1.1' encoding=\"UTF-8\" standalone=\"yes\"?>",
                true,
            ),
            ("<?xml version=\"1.2\"?>", false),
            ("<?xml version=\"2.0\"?>", false),
            ("<?xml version=\"1.0\" standalone=\"maybe\"?>", false),
            ("", true),
        ] {
            let xml = format!("{decl}{BODY}");
            assert_eq!(parse_auth_request(xml.as_bytes()).is_ok(), ok, "{decl}");
        }
    }

    #[test]
    fn doctype_is_tolerated_but_entities_are_never_expanded() {
        let ok = format!("<!DOCTYPE c>{BODY}");
        assert!(parse_auth_request(ok.as_bytes()).is_ok());
        let unused = format!("<?xml version=\"1.0\"?>\n<!DOCTYPE c [<!ENTITY e \"x\">]>{BODY}");
        assert!(parse_auth_request(unused.as_bytes()).is_ok());
        let external = format!("<!DOCTYPE c SYSTEM \"http://127.0.0.1:1/x.dtd\">{BODY}");
        assert!(parse_auth_request(external.as_bytes()).is_ok());
        let used =
            "<!DOCTYPE c [<!ENTITY e \"x\">]><c><opaque/><sso-v2-login>&e;</sso-v2-login></c>";
        assert_eq!(parse_auth_request(used.as_bytes()), Err(Error::Protocol));
        let in_cdata = "<!DOCTYPE c [<!ENTITY e \"x\">]><c><opaque/><sso-v2-login><![CDATA[&e;]]></sso-v2-login></c>";
        assert_eq!(
            parse_auth_request(in_cdata.as_bytes()).unwrap().login_url,
            "&e;"
        );
    }

    #[test]
    fn byte_order_mark_is_skipped() {
        let xml = format!("\u{feff}<?xml version=\"1.0\"?>{BODY}");
        assert_eq!(parse_auth_request(xml.as_bytes()).unwrap().login_url, "u");
    }

    #[test]
    fn well_formedness_is_strict() {
        for xml in [
            "<c><opaque/><sso-v2-login>a & b</sso-v2-login></c>",
            "<c><opaque/><sso-v2-login>u</sso-v2-login></c>junk",
            "<c><opaque/><sso-v2-login>u</sso-v2-login></c><d/>",
            "<c a=\"1\" a=\"2\"><opaque/><sso-v2-login>u</sso-v2-login></c>",
            "<c><opaque/><sso-v2-login>u]]></sso-v2-login></c>",
            "<c><opaque/><sso-v2-login>u&#1;</sso-v2-login></c>",
            "<c a=<><opaque/><sso-v2-login>u</sso-v2-login></c>",
            " <?xml version=\"1.0\"?><c><opaque/><sso-v2-login>u</sso-v2-login></c>",
        ] {
            assert_eq!(
                parse_auth_request(xml.as_bytes()),
                Err(Error::Protocol),
                "{xml}"
            );
        }
    }

    #[test]
    fn line_endings_are_normalised() {
        let xml = "<c><opaque/><sso-v2-login>a\r\nb\rc</sso-v2-login></c>";
        assert_eq!(
            parse_auth_request(xml.as_bytes()).unwrap().login_url,
            "a\nb\nc"
        );
    }
}
