//! Pattern matching and replacement byte specifications backed by `regex-automata`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use regex_automata::meta::Regex;
use regex_automata::util::syntax;
use regex_automata::{Input, PatternID, Span};
use regex_syntax::hir::{Class, ClassBytes, ClassBytesRange, Hir};

/// Reference to a capture group used to anchor a patch write position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptureRef {
    Index(usize),
    Name(String),
}

/// Compiled byte pattern backed by `regex_automata::meta::Regex`.
///
/// Built either from IDA-style hex tokens (`01 ? ?? 4? ?A`) or from a raw byte
/// regular expression (`unicode(false)`, `utf8(false)`, `dot_matches_new_line(true)`).
#[derive(Clone, Debug)]
pub struct Pattern {
    regex: Regex,
    capture_group: Option<usize>,
}

/// Replacement byte sequence where `None` preserves the original byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replacement {
    bytes: Vec<Option<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    message: String,
}

impl ParseError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn byte_regex_config() -> regex_automata::meta::Config {
    Regex::config().utf8_empty(false)
}

fn byte_syntax_config() -> syntax::Config {
    syntax::Config::new()
        .unicode(false)
        .utf8(false)
        .dot_matches_new_line(true)
}

impl Pattern {
    /// Parses an IDA-style whitespace-separated byte pattern (`AA`, `?`, `??`, `A?`, `?A`)
    /// into a `regex_automata` byte matcher.
    pub fn parse_ida(input: &str) -> Result<Self, ParseError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(ParseError::new("pattern must not be empty"));
        }

        let mut parts = Vec::new();
        for token in trimmed.split_whitespace() {
            parts.push(parse_ida_token(token)?);
        }
        if parts.is_empty() {
            return Err(ParseError::new("pattern must contain at least one byte"));
        }

        let hir = Hir::concat(parts);
        let regex = Regex::builder()
            .configure(byte_regex_config())
            .build_from_hir(&hir)
            .map_err(|err| ParseError::new(format!("failed to compile pattern: {err}")))?;

        Ok(Self {
            regex,
            capture_group: None,
        })
    }

    /// Parses a byte-mode regular expression and optionally resolves a capture
    /// group reference (`Index` or `Name`) to anchor patch writes.
    pub fn parse_regex(input: &str, capture: Option<&CaptureRef>) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(ParseError::new("regex must not be empty"));
        }

        let regex = Regex::builder()
            .configure(byte_regex_config())
            .syntax(byte_syntax_config())
            .build(input)
            .map_err(|err| ParseError::new(format!("invalid regex: {err}")))?;

        let capture_group = match capture {
            None => None,
            Some(CaptureRef::Index(idx)) => {
                let len = regex.group_info().group_len(PatternID::ZERO);
                if *idx >= len {
                    return Err(ParseError::new(format!(
                        "capture group {idx} out of range (regex has {len} group(s), 0..{len})"
                    )));
                }
                Some(*idx)
            }
            Some(CaptureRef::Name(name)) => {
                let Some(idx) = regex.group_info().to_index(PatternID::ZERO, name) else {
                    return Err(ParseError::new(format!(
                        "named capture group '{name}' not found in regex"
                    )));
                };
                Some(idx)
            }
        };

        Ok(Self {
            regex,
            capture_group,
        })
    }

    /// Returns the non-overlapping match spans in `haystack`.
    ///
    /// When a capture group is configured, returns that group's span for each match
    /// (failing if a match did not participate in the configured group).
    pub fn find_all_in(&self, haystack: &[u8]) -> Result<Vec<Span>, String> {
        let mut cache = self.regex.create_cache();
        let mut out = Vec::new();
        let mut pos = 0usize;

        match self.capture_group {
            None => {
                while pos <= haystack.len() {
                    let input = Input::new(haystack).range(pos..);
                    let Some(m) = self.regex.search_with(&mut cache, &input) else {
                        break;
                    };
                    out.push(m.span());
                    pos = if m.end() > m.start() {
                        m.end()
                    } else {
                        m.end() + 1
                    };
                }
            }
            Some(group_idx) => {
                let mut caps = self.regex.create_captures();
                while pos <= haystack.len() {
                    let input = Input::new(haystack).range(pos..);
                    self.regex.search_captures_with(&mut cache, &input, &mut caps);
                    let Some(whole) = caps.get_match() else {
                        break;
                    };
                    let Some(span) = caps.get_group(group_idx) else {
                        return Err(format!(
                            "capture group {group_idx} did not participate in match at {:#x}..{:#x}",
                            whole.start(),
                            whole.end()
                        ));
                    };
                    out.push(span);
                    pos = if whole.end() > whole.start() {
                        whole.end()
                    } else {
                        whole.end() + 1
                    };
                }
            }
        }

        Ok(out)
    }
}

fn parse_ida_token(token: &str) -> Result<Hir, ParseError> {
    match token.as_bytes() {
        b"?" | b"??" => Ok(Hir::class(Class::Bytes(ClassBytes::new([
            ClassBytesRange::new(0x00, 0xFF),
        ])))),
        [hi, lo] => {
            let (m_hi, v_hi) = parse_ida_nibble(*hi)?;
            let (m_lo, v_lo) = parse_ida_nibble(*lo)?;
            match (m_hi, m_lo) {
                (0xF, 0xF) => Ok(Hir::literal([(v_hi << 4) | v_lo])),
                (0x0, 0x0) => Ok(Hir::class(Class::Bytes(ClassBytes::new([
                    ClassBytesRange::new(0x00, 0xFF),
                ])))),
                // Fixed high nibble (`4?`) is a single contiguous byte range `0x40..=0x4F`.
                (0xF, 0x0) => {
                    let start = v_hi << 4;
                    Ok(Hir::class(Class::Bytes(ClassBytes::new([
                        ClassBytesRange::new(start, start | 0x0F),
                    ]))))
                }
                // Fixed low nibble (`?A`) matches 16 disjoint bytes `0x0A, 0x1A, ..., 0xFA`.
                (0x0, 0xF) => {
                    let ranges = (0u8..16).map(|hi| {
                        let byte = (hi << 4) | v_lo;
                        ClassBytesRange::new(byte, byte)
                    });
                    Ok(Hir::class(Class::Bytes(ClassBytes::new(ranges))))
                }
                _ => unreachable!(),
            }
        }
        _ => Err(ParseError::new(format!("invalid pattern token '{token}'"))),
    }
}

fn parse_ida_nibble(ch: u8) -> Result<(u8, u8), ParseError> {
    if ch == b'?' {
        Ok((0x0, 0x0))
    } else if let Some(n) = hex_nibble(ch) {
        Ok((0xF, n))
    } else {
        Err(ParseError::new(format!(
            "invalid pattern character '{}'",
            ch as char
        )))
    }
}

impl Replacement {
    /// Parses whitespace-separated hex bytes and `?` / `??` wildcards.
    /// Wildcards leave the existing target byte untouched.
    pub fn parse(input: &str) -> Result<Self, ParseError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(ParseError::new("replacement must not be empty"));
        }

        let mut bytes = Vec::new();
        for token in trimmed.split_whitespace() {
            let entry = match token.as_bytes() {
                b"?" | b"??" => None,
                [hi, lo] => {
                    let h = hex_nibble(*hi).ok_or_else(|| {
                        ParseError::new(format!("invalid hex token '{token}' in replacement"))
                    })?;
                    let l = hex_nibble(*lo).ok_or_else(|| {
                        ParseError::new(format!("invalid hex token '{token}' in replacement"))
                    })?;
                    Some((h << 4) | l)
                }
                _ => {
                    return Err(ParseError::new(format!(
                        "invalid replacement token '{token}'"
                    )));
                }
            };
            bytes.push(entry);
        }

        if bytes.iter().all(Option::is_none) {
            return Err(ParseError::new(
                "replacement must specify at least one non-wildcard byte",
            ));
        }

        Ok(Self { bytes })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    #[inline]
    pub fn as_slice(&self) -> &[Option<u8>] {
        &self.bytes
    }

    /// Merges replacement bytes onto a copy of `existing` (preserving bytes at
    /// `None` positions) and returns the resulting contiguous buffer to write.
    pub fn materialize(&self, existing: &[u8]) -> Vec<u8> {
        debug_assert!(existing.len() >= self.bytes.len());
        self.bytes
            .iter()
            .zip(existing.iter())
            .map(|(rep, &orig)| rep.unwrap_or(orig))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ida_exact_wildcards_and_nibbles_match_bytes() {
        let pat = Pattern::parse_ida("01 ? ?? 4? ?A ff").unwrap();
        let hay = [0x00, 0x01, 0x0A, 0xFE, 0x4C, 0x9A, 0xFF, 0x00];
        assert_eq!(pat.find_all_in(&hay).unwrap(), alloc::vec![Span::from(1..7)]);

        // Non-matching high nibble (`5C` instead of `4?`).
        let miss_hi = [0x01, 0x00, 0x00, 0x5C, 0x9A, 0xFF];
        assert!(pat.find_all_in(&miss_hi).unwrap().is_empty());

        // Non-matching low nibble (`9B` instead of `?A`).
        let miss_lo = [0x01, 0x00, 0x00, 0x4C, 0x9B, 0xFF];
        assert!(pat.find_all_in(&miss_lo).unwrap().is_empty());
    }

    #[test]
    fn ida_wildcard_matches_newlines_and_non_utf8() {
        let pat = Pattern::parse_ida("FF ? 80").unwrap();
        let hay = [0xFF, b'\n', 0x80, 0xFF, 0xFE, 0x80];
        assert_eq!(
            pat.find_all_in(&hay).unwrap(),
            alloc::vec![Span::from(0..3), Span::from(3..6)]
        );
    }

    #[test]
    fn regex_matches_arbitrary_bytes_and_alternations() {
        let pat = Pattern::parse_regex(r"\x48\x8B.{1,3}(\x74|\x75)\x05", None).unwrap();
        let hay = [
            0x48, 0x8B, b'\n', 0xFE, 0x75, 0x05, // matches with newline & non-UTF-8 byte
            0x48, 0x8B, 0xC0, 0x74, 0x05, // matches with 1-byte gap
        ];
        assert_eq!(
            pat.find_all_in(&hay).unwrap(),
            alloc::vec![Span::from(0..6), Span::from(6..11)]
        );
    }

    #[test]
    fn regex_capture_group_by_index_and_name() {
        let pat_idx = Pattern::parse_regex(
            r"\x48\x8B.{1,4}(\x74|\x75).",
            Some(&CaptureRef::Index(1)),
        )
        .unwrap();
        let hay = [0x00, 0x48, 0x8B, 0x01, 0x02, 0x74, 0x09];
        assert_eq!(
            pat_idx.find_all_in(&hay).unwrap(),
            alloc::vec![Span::from(5..6)]
        );

        let pat_name = Pattern::parse_regex(
            r"\x48\x8B.{1,4}(?P<jmp>\x74|\x75).",
            Some(&CaptureRef::Name(String::from("jmp"))),
        )
        .unwrap();
        assert_eq!(
            pat_name.find_all_in(&hay).unwrap(),
            alloc::vec![Span::from(5..6)]
        );
    }

    #[test]
    fn regex_unmatched_optional_capture_returns_error() {
        let pat = Pattern::parse_regex(
            r"\x48(?P<opt>\x90)?\xC3",
            Some(&CaptureRef::Name(String::from("opt"))),
        )
        .unwrap();
        let err = pat.find_all_in(&[0x48, 0xC3]).unwrap_err();
        assert!(err.contains("did not participate"));
    }

    #[test]
    fn rejects_invalid_patterns_and_captures() {
        assert!(Pattern::parse_ida("").is_err());
        assert!(Pattern::parse_ida("GG").is_err());
        assert!(Pattern::parse_ida("#FF48").is_err());
        assert!(Pattern::parse_regex("", None).is_err());
        assert!(Pattern::parse_regex("(", None).is_err());
        assert!(Pattern::parse_regex(r"\x48", Some(&CaptureRef::Index(1))).is_err());
        assert!(
            Pattern::parse_regex(r"\x48", Some(&CaptureRef::Name(String::from("missing"))))
                .is_err()
        );
        assert!(Replacement::parse("").is_err());
        assert!(Replacement::parse("? ??").is_err());
        assert!(Replacement::parse("4?").is_err());
    }

    #[test]
    fn replacement_wildcards_preserve_original_bytes() {
        let rep = Replacement::parse("90 ? ?? C3").unwrap();
        assert_eq!(
            rep.materialize(&[0x11, 0x22, 0x33, 0x44]),
            alloc::vec![0x90, 0x22, 0x33, 0xC3]
        );
    }
}
