//! `.env` parsing and serialization.
//!
//! Deliberately handles the cases that make hand-rolled parsers wrong: `export`
//! prefixes, single vs. double quoting, escapes, multi-line quoted values,
//! inline comments after unquoted values, CRLF, and a leading BOM.

use crate::error::{Error, Result};

/// Parse `.env` text into ordered key/value pairs. Later duplicates win, but
/// both are returned so the caller can report the collision.
pub fn parse(input: &str) -> Result<Vec<(String, String)>> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut out: Vec<(String, String)> = Vec::new();

    while i < chars.len() {
        // Skip blank space, including line breaks.
        while i < chars.len() && chars[i].is_whitespace() {
            if chars[i] == '\n' {
                line += 1;
            }
            i += 1;
        }
        if i >= chars.len() {
            break;
        }

        // Whole-line comment.
        if chars[i] == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }

        let start_line = line;

        // Optional `export ` prefix.
        if matches_at(&chars, i, "export") {
            let after = i + 6;
            if after < chars.len() && (chars[after] == ' ' || chars[after] == '\t') {
                i = after;
                while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
                    i += 1;
                }
            }
        }

        // Key runs up to '='.
        let key_start = i;
        while i < chars.len() && chars[i] != '=' && chars[i] != '\n' {
            i += 1;
        }
        if i >= chars.len() || chars[i] == '\n' {
            return Err(Error::DotenvParse {
                line: start_line,
                reason: "expected KEY=VALUE".into(),
            });
        }
        let key: String = chars[key_start..i].iter().collect::<String>().trim().to_string();
        if key.is_empty() {
            return Err(Error::DotenvParse {
                line: start_line,
                reason: "missing key before '='".into(),
            });
        }
        crate::vault::validate_key_name(&key).map_err(|_| Error::DotenvParse {
            line: start_line,
            reason: format!("{key:?} is not a usable environment variable name"),
        })?;
        i += 1; // consume '='

        // Leading spaces before the value are not part of it.
        while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
            i += 1;
        }

        let value = if i < chars.len() && (chars[i] == '"' || chars[i] == '\'') {
            let quote = chars[i];
            i += 1;
            let mut v = String::new();
            let mut closed = false;
            while i < chars.len() {
                let c = chars[i];
                if c == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                if c == '\\' && quote == '"' {
                    // Escapes are only interpreted inside double quotes, which
                    // is what every shell and dotenv implementation does.
                    i += 1;
                    if i >= chars.len() {
                        break;
                    }
                    match chars[i] {
                        'n' => v.push('\n'),
                        'r' => v.push('\r'),
                        't' => v.push('\t'),
                        '0' => v.push('\0'),
                        '\\' => v.push('\\'),
                        '"' => v.push('"'),
                        '\'' => v.push('\''),
                        '$' => v.push('$'),
                        '\n' => line += 1, // line continuation
                        other => {
                            v.push('\\');
                            v.push(other);
                        }
                    }
                    i += 1;
                    continue;
                }
                if c == '\n' {
                    line += 1;
                }
                v.push(c);
                i += 1;
            }
            if !closed {
                return Err(Error::DotenvParse {
                    line: start_line,
                    reason: format!("unterminated {quote} quoted value"),
                });
            }
            // Anything after the closing quote on this line is ignored.
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            v
        } else {
            let vs = i;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            let raw: String = chars[vs..i].iter().collect();
            strip_inline_comment(&raw).trim_end().to_string()
        };

        out.push((key, value));
    }

    Ok(out)
}

fn matches_at(chars: &[char], i: usize, word: &str) -> bool {
    let w: Vec<char> = word.chars().collect();
    if i + w.len() > chars.len() {
        return false;
    }
    chars[i..i + w.len()] == w[..]
}

/// In an unquoted value, a `#` that follows whitespace starts a comment. A `#`
/// with no space before it is a literal character — `PASS=abc#123` is a real
/// password, not a comment.
fn strip_inline_comment(s: &str) -> &str {
    let bytes: Vec<char> = s.chars().collect();
    let mut byte_idx = 0usize;
    for (n, c) in bytes.iter().enumerate() {
        if *c == '#' && (n == 0 || bytes[n - 1].is_whitespace()) {
            return &s[..byte_idx];
        }
        byte_idx += c.len_utf8();
    }
    s
}

/// Render pairs back to `.env` text, quoting only when necessary.
pub fn serialize(pairs: &[(String, String)]) -> String {
    let mut out = String::new();
    for (k, v) in pairs {
        out.push_str(k);
        out.push('=');
        out.push_str(&quote_if_needed(v));
        out.push('\n');
    }
    out
}

fn quote_if_needed(v: &str) -> String {
    let needs_quotes = v.is_empty()
        || v.chars().any(|c| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '#' | '$' | '\\' | '`')
        });
    if !needs_quotes {
        return v.to_string();
    }
    let mut s = String::with_capacity(v.len() + 2);
    s.push('"');
    for c in v.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            '$' => s.push_str("\\$"),
            other => s.push(other),
        }
    }
    s.push('"');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Vec<(String, String)> {
        parse(s).unwrap()
    }

    #[test]
    fn basic_pairs() {
        let v = p("A=1\nB=2\n");
        assert_eq!(v, vec![("A".into(), "1".into()), ("B".into(), "2".into())]);
    }

    #[test]
    fn comments_and_blank_lines() {
        let v = p("# leading comment\n\nA=1\n\n  # indented comment\nB=2\n");
        assert_eq!(v.len(), 2);
    }

    #[test]
    fn export_prefix() {
        assert_eq!(p("export A=1\n"), vec![("A".into(), "1".into())]);
        assert_eq!(p("export   A=1\n"), vec![("A".into(), "1".into())]);
    }

    #[test]
    fn single_quotes_are_literal() {
        let v = p(r#"A='no \n escape and # not a comment'"#);
        assert_eq!(v[0].1, r"no \n escape and # not a comment");
    }

    #[test]
    fn double_quote_escapes() {
        let v = p(r#"A="line1\nline2\ttabbed \"quoted\"""#);
        assert_eq!(v[0].1, "line1\nline2\ttabbed \"quoted\"");
    }

    #[test]
    fn multiline_quoted_value() {
        let v = p("KEY=\"-----BEGIN KEY-----\nabc\ndef\n-----END KEY-----\"\nNEXT=1\n");
        assert!(v[0].1.contains('\n'));
        assert_eq!(v[1].0, "NEXT");
    }

    #[test]
    fn inline_comment_only_after_whitespace() {
        assert_eq!(p("A=value # comment")[0].1, "value");
        assert_eq!(p("A=abc#123")[0].1, "abc#123");
    }

    #[test]
    fn trailing_whitespace_trimmed_when_unquoted_kept_when_quoted() {
        assert_eq!(p("A=value   ")[0].1, "value");
        assert_eq!(p(r#"A="value   ""#)[0].1, "value   ");
    }

    #[test]
    fn crlf_and_bom() {
        let v = p("\u{feff}A=1\r\nB=2\r\n");
        assert_eq!(v[0].0, "A");
        assert_eq!(v[0].1, "1", "CR must not survive into the value");
        assert_eq!(v[1].1, "2");
    }

    #[test]
    fn empty_value() {
        assert_eq!(p("A=\nB=2\n")[0].1, "");
        assert_eq!(p(r#"A="""#)[0].1, "");
    }

    #[test]
    fn unterminated_quote_is_an_error_with_a_line_number() {
        match parse("A=1\nB=\"oops\n") {
            Err(Error::DotenvParse { line, .. }) => assert_eq!(line, 2),
            other => panic!("expected DotenvParse, got {other:?}"),
        }
    }

    #[test]
    fn missing_equals_is_an_error() {
        assert!(parse("JUST_A_KEY\n").is_err());
    }

    #[test]
    fn bad_key_name_is_rejected() {
        assert!(parse("has-dash=1\n").is_err());
        assert!(parse("1LEADING=1\n").is_err());
    }

    #[test]
    fn round_trip_through_serialize() {
        let original = vec![
            ("SIMPLE".to_string(), "value".to_string()),
            ("SPACES".to_string(), "has spaces".to_string()),
            ("NEWLINE".to_string(), "a\nb".to_string()),
            ("HASH".to_string(), "abc#123".to_string()),
            ("QUOTE".to_string(), "say \"hi\"".to_string()),
            ("EMPTY".to_string(), String::new()),
            ("DOLLAR".to_string(), "$HOME".to_string()),
            ("BACKSLASH".to_string(), "a\\b".to_string()),
        ];
        let text = serialize(&original);
        let reparsed = parse(&text).unwrap();
        assert_eq!(reparsed, original, "serialize -> parse must be lossless");
    }
}
