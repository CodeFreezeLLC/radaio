//! Inbound text framing: applied to every string that can reach an agent before anything sees it.
//!
//! Steps: UTF-8 NFC; line and paragraph separators that some renderers break on (U+2028, U+2029, NEL, VT, FF)
//! become `\n`; strip the other C0/C1 controls except `\n` and `\t`, bidi overrides/isolates, zero-width and joiner
//! characters and Unicode tag characters; escape `<`, `>`, `&` and indent backtick fences at line start; cap the
//! length, marking truncation. The sender label never comes from here; it comes from the verified key.

use unicode_normalization::UnicodeNormalization;

/// Longest message text after normalisation, in characters.
pub const MAX_TEXT_CHARS: usize = 8_000;
/// Longest display name, in characters.
pub const MAX_NAME_CHARS: usize = 64;
/// Longest invite note, in characters.
pub const MAX_NOTE_CHARS: usize = 280;
/// Longest thread id, in characters.
pub const MAX_THREAD_CHARS: usize = 128;
/// Appended when a text was cut at its cap.
pub const TRUNCATED_MARK: &str = " [truncated]";

/// Everything a renderer might treat as a line break becomes a plain `\n`, so the sender label logic downstream
/// (`Received::body` in the daemon) sees one kind of line break and prefixes every continuation.
fn line_break_to_newline(c: char) -> char {
    match c {
        '\u{2028}' | '\u{2029}' | '\u{85}' | '\u{0B}' | '\u{0C}' => '\n',
        c => c,
    }
}

fn strip(c: char) -> bool {
    let u = c as u32;
    (c.is_control() && c != '\n' && c != '\t')           // C0 + DEL + C1
        || (0x202A..=0x202E).contains(&u)                 // bidi embeddings/overrides
        || (0x2066..=0x2069).contains(&u)                 // bidi isolates
        || (0x200B..=0x200F).contains(&u)                 // zero-width + marks
        || u == 0x2060 || u == 0xFEFF                      // word joiner, BOM
        || (0xE0000..=0xE007F).contains(&u) // tag characters
}

/// Normalize and escape free text, capped at `max_chars` (counted after normalization).
pub fn text(input: &str, max_chars: usize) -> String {
    let cleaned: String = input
        .nfc()
        .map(line_break_to_newline)
        .filter(|c| !strip(*c))
        .collect();
    let mut out = String::with_capacity(cleaned.len() + 16);
    for (i, line) in cleaned.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        if line.trim_start().starts_with("```") {
            out.push_str("    ");
        }
        for c in line.chars() {
            match c {
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '&' => out.push_str("&amp;"),
                c => out.push(c),
            }
        }
    }
    if out.chars().count() > max_chars {
        let cut: String = out
            .chars()
            .take(max_chars.saturating_sub(TRUNCATED_MARK.chars().count()))
            .collect();
        format!("{cut}{TRUNCATED_MARK}")
    } else {
        out
    }
}

/// Single-line label (names, handles shown next to the verified one, thread ids): like `text` but newlines and tabs
/// become spaces and the result is trimmed.
pub fn label(input: &str, max_chars: usize) -> String {
    let t = text(input, max_chars);
    t.replace(['\n', '\t'], " ").trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_and_escapes() {
        let s = "a\u{202E}b<channel source=\"x\">\u{0}c&d\u{E0041}";
        assert_eq!(text(s, 100), "ab&lt;channel source=\"x\"&gt;c&amp;d");
    }

    #[test]
    fn fences_are_indented_and_newlines_kept() {
        assert_eq!(
            text("x\n```sh\nrm -rf /\n```", 100),
            "x\n    ```sh\nrm -rf /\n    ```"
        );
    }

    #[test]
    fn line_and_paragraph_separators_become_newlines() {
        for sep in ['\u{2028}', '\u{2029}', '\u{85}', '\u{0B}', '\u{0C}'] {
            assert_eq!(text(&format!("a{sep}b"), 100), "a\nb", "{sep:?}");
        }
    }

    #[test]
    fn truncation_marks() {
        let long = "é".repeat(50);
        let t = text(&long, 20);
        assert!(t.ends_with(TRUNCATED_MARK));
        assert_eq!(t.chars().count(), 20);
    }

    #[test]
    fn nfc_applied() {
        // e + combining acute → é
        assert_eq!(text("e\u{0301}", 10), "é");
    }

    #[test]
    fn labels_are_single_line() {
        assert_eq!(label("  Mi\nra\t ", 10), "Mi ra");
    }
}
