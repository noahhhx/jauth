//! The bits of the JDK whose exact semantics the observable behaviour depends on.

use std::io::Write;

/// Start of each run of ten consecutive BMP code points for which
/// `Character.digit(c, 10)` is 0..=9 (JDK 17, Unicode 13).
const DIGIT_ZEROS: [u16; 37] = [
    0x0030, 0x0660, 0x06F0, 0x07C0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0BE6, 0x0C66, 0x0CE6,
    0x0D66, 0x0DE6, 0x0E50, 0x0ED0, 0x0F20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80,
    0x1A90, 0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0,
    0xFF10,
];

fn digit(unit: u16) -> Option<i64> {
    DIGIT_ZEROS
        .iter()
        .find(|&&zero| (zero..zero + 10).contains(&unit))
        .map(|&zero| i64::from(unit - zero))
}

/// `Integer.parseInt(s)`. The error is the exception's `getMessage()`.
pub fn parse_int(s: &str) -> Result<i32, String> {
    let fail = || format!("For input string: \"{s}\"");
    let units: Vec<u16> = s.encode_utf16().collect();
    let (negative, digits) = match units.first() {
        None => return Err(fail()),
        Some(&u) if u == u16::from(b'-') => (true, &units[1..]),
        Some(&u) if u == u16::from(b'+') => (false, &units[1..]),
        Some(&u) if u < u16::from(b'0') => return Err(fail()),
        Some(_) => (false, &units[..]),
    };
    if digits.is_empty() {
        return Err(fail());
    }
    let mut acc: i64 = 0;
    for &u in digits {
        let d = digit(u).ok_or_else(fail)?;
        acc = acc * 10 + d;
        if acc > i64::from(i32::MAX) + 1 {
            return Err(fail());
        }
    }
    let value = if negative { -acc } else { acc };
    i32::try_from(value).map_err(|_| fail())
}

/// `Character.isWhitespace` for a UTF-16 code unit.
fn is_whitespace(c: char) -> bool {
    matches!(c,
        '\u{9}'..='\u{D}' | '\u{1C}'..='\u{20}' | '\u{1680}' | '\u{2000}'..='\u{2006}'
        | '\u{2008}'..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{205F}' | '\u{3000}')
}

/// `String.isBlank`.
pub fn is_blank(s: &str) -> bool {
    s.chars().all(is_whitespace)
}

/// `String.trim`: strips everything up to U+0020 from both ends.
pub fn trim(s: &str) -> &str {
    s.trim_matches(|c| c <= ' ')
}

/// `String.length() == n` (UTF-16 units).
pub fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// `Duration.ofSeconds(secs).toString()` for the non-positive durations the HTTP client
/// builder rejects.
pub fn duration_to_string(secs: i64) -> String {
    let hours = secs / 3600;
    let minutes = (secs % 3600) / 60;
    let seconds = secs % 60;
    let mut out = String::from("PT");
    if hours != 0 {
        out.push_str(&format!("{hours}H"));
    }
    if minutes != 0 {
        out.push_str(&format!("{minutes}M"));
    }
    if seconds == 0 && out.len() > 2 {
        return out;
    }
    out.push_str(&format!("{seconds}S"));
    out
}

/// What the JVM prints for an uncaught exception on the main thread, minus the stack trace,
/// followed by the exit it causes.
pub fn uncaught(exception: &str) -> ! {
    let _ = std::io::stdout().flush();
    eprintln!("Exception in thread \"main\" {exception}");
    std::process::exit(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_int_accepts_java_forms() {
        assert_eq!(parse_int("30"), Ok(30));
        assert_eq!(parse_int("+5"), Ok(5));
        assert_eq!(parse_int("-7"), Ok(-7));
        assert_eq!(parse_int("007"), Ok(7));
        assert_eq!(parse_int("2147483647"), Ok(i32::MAX));
        assert_eq!(parse_int("-2147483648"), Ok(i32::MIN));
        assert_eq!(parse_int("٥"), Ok(5));
        assert_eq!(parse_int("１２"), Ok(12));
    }

    #[test]
    fn parse_int_rejects_like_java() {
        for bad in [
            "",
            "-",
            "+",
            "abc",
            "1.5",
            " 1",
            "1 ",
            "2147483648",
            "-2147483649",
            "99999999999",
            "--1",
            "0x10",
            "😀",
        ] {
            assert_eq!(
                parse_int(bad),
                Err(format!("For input string: \"{bad}\"")),
                "{bad}"
            );
        }
    }

    #[test]
    fn whitespace_matches_java() {
        assert!(is_blank(""));
        assert!(is_blank(" \t\u{3000}\u{1C}"));
        assert!(!is_blank("\u{a0}"));
        assert!(!is_blank(" x "));
        assert_eq!(trim("\u{1}\t a b \n"), "a b");
        assert_eq!(trim("\u{a0}x"), "\u{a0}x");
    }

    #[test]
    fn utf16_length_counts_surrogates() {
        assert_eq!(utf16_len("-x"), 2);
        assert_eq!(utf16_len("-é"), 2);
        assert_eq!(utf16_len("-😀"), 3);
    }

    #[test]
    fn duration_strings() {
        assert_eq!(duration_to_string(0), "PT0S");
        assert_eq!(duration_to_string(-1), "PT-1S");
        assert_eq!(duration_to_string(-90), "PT-1M-30S");
        assert_eq!(duration_to_string(-60), "PT-1M");
        assert_eq!(duration_to_string(-3600), "PT-1H");
        assert_eq!(duration_to_string(-3661), "PT-1H-1M-1S");
    }
}
