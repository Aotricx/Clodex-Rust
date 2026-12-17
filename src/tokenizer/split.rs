//! Hand-written o200k_base pre-tokenizer.
//!
//! Go Clodex splits text with tiktoken-go's regexp2cg-compiled matcher for
//!
//! ```text
//! [^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]*[\p{Ll}\p{Lm}\p{Lo}\p{M}]+(?i:'s|'t|'re|'ve|'m|'ll|'d)?
//! |[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]+[\p{Ll}\p{Lm}\p{Lo}\p{M}]*(?i:'s|'t|'re|'ve|'m|'ll|'d)?
//! |\p{N}{1,3}| ?[^\s\p{L}\p{N}]+[\r\n/]*|\s*[\r\n]+|\s+(?!\S)|\s+
//! ```
//!
//! This module reproduces that generated matcher step for step, including two
//! behaviours that differ from a textbook backtracking engine:
//!
//! * `\s` is Go's `unicode.IsSpace`, and the case-insensitive `'s`/`'t`
//!   alternatives also accept U+017F (ſ), as .NET case folding does.
//! * When `\s*[\r\n]+` backtracks, the generated code jumps to the FIRST
//!   `\r`/`\n` of the white-space run rather than the last, so `" \n \n x"`
//!   yields `" \n"` and not `" \n \n"`.
//!
//! Matching runs over runes (`char`s), as regexp2 does.

use crate::unicode::{self, Category};

/// `[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]`
const UPPERISH: u8 = 1;
/// `[\p{Ll}\p{Lm}\p{Lo}\p{M}]`
const LOWERISH: u8 = 2;
/// `[^\r\n\p{L}\p{N}]`
const PREFIX: u8 = 4;
/// `\p{N}`
const NUMBER: u8 = 8;
/// `[^\s\p{L}\p{N}]`
const PUNCT: u8 = 16;
/// `\s`
const SPACE: u8 = 32;

/// The ASCII bitmaps regexp2cg emitted for `[^\r\n\p{L}\p{N}]` and
/// `[^\s\p{L}\p{N}]` (low word: U+0000-U+003F, high word: U+0040-U+007F).
/// Both omit U+007F (DEL), so Go matches no branch at a DEL and drops it.
const PREFIX_ASCII: (u64, u64) = (0xfc00_ffff_ffff_dbff, 0x7800_0001_f800_0001);
const PUNCT_ASCII: (u64, u64) = (0xfc00_fffe_ffff_c1ff, 0x7800_0001_f800_0001);

fn in_ascii_bitmap(cp: u32, (lo, hi): (u64, u64)) -> bool {
    if cp < 64 {
        lo >> cp & 1 == 1
    } else {
        hi >> (cp - 64) & 1 == 1
    }
}

fn flags(c: char) -> u8 {
    let category = unicode::category(c);
    let space = unicode::is_space(c);
    let mut flags = match category {
        Category::UppercaseLetter | Category::TitlecaseLetter => UPPERISH,
        Category::LowercaseLetter => LOWERISH,
        Category::ModifierLetter | Category::OtherLetter => UPPERISH | LOWERISH,
        Category::Mark => UPPERISH | LOWERISH | PREFIX | PUNCT,
        Category::Number => NUMBER,
        Category::Other => PREFIX | PUNCT,
    };
    if space {
        flags = (flags & !PUNCT) | SPACE;
    }
    if c == '\r' || c == '\n' {
        flags &= !PREFIX;
    }
    if c.is_ascii() {
        flags &= !(PREFIX | PUNCT);
        if in_ascii_bitmap(c as u32, PREFIX_ASCII) {
            flags |= PREFIX;
        }
        if in_ascii_bitmap(c as u32, PUNCT_ASCII) {
            flags |= PUNCT;
        }
    }
    flags
}

struct Matcher<'a> {
    chars: &'a [char],
    flags: &'a [u8],
}

impl Matcher<'_> {
    fn len(&self) -> usize {
        self.chars.len()
    }

    /// Number of consecutive chars from `from` whose flags intersect `mask`.
    fn run(&self, from: usize, mask: u8) -> usize {
        self.flags[from..]
            .iter()
            .take_while(|&&f| f & mask != 0)
            .count()
    }

    fn has(&self, at: usize, mask: u8) -> bool {
        self.flags.get(at).is_some_and(|f| f & mask != 0)
    }

    fn is_newline(&self, at: usize) -> bool {
        matches!(self.chars.get(at), Some('\r' | '\n'))
    }

    /// `(?i:'s|'t|'re|'ve|'m|'ll|'d)?`, atomic: returns the end position.
    fn contraction(&self, at: usize) -> usize {
        let c = self.chars;
        if c.get(at) != Some(&'\'') {
            return at;
        }
        // The generated code compares `rune | 0x20` against the lowercase
        // ASCII letter.
        let folds_to = |i: usize, lower: u32| c.get(i).is_some_and(|&ch| ch as u32 | 0x20 == lower);
        match c.get(at + 1) {
            Some('S' | 'T' | 's' | 't' | 'ſ' | 'M' | 'm' | 'D' | 'd') => at + 2,
            Some('R' | 'r' | 'V' | 'v') if folds_to(at + 2, 'e' as u32) => at + 3,
            Some('L' | 'l') if folds_to(at + 2, 'l' as u32) => at + 3,
            _ => at,
        }
    }

    /// Branch 0 after the optional prefix: `[UPPERISH]*[LOWERISH]+contraction?`.
    fn lower_word(&self, start: usize) -> Option<usize> {
        let mut k = start + self.run(start, UPPERISH);
        loop {
            let lower = self.run(k, LOWERISH);
            if lower > 0 {
                return Some(self.contraction(k + lower));
            }
            if k == start {
                return None;
            }
            k -= 1;
        }
    }

    /// Branch 1 after the optional prefix: `[UPPERISH]+[LOWERISH]*contraction?`.
    fn upper_word(&self, start: usize) -> Option<usize> {
        let upper = self.run(start, UPPERISH);
        if upper == 0 {
            return None;
        }
        let end = start + upper;
        Some(self.contraction(end + self.run(end, LOWERISH)))
    }

    /// Tries a word branch with the optional prefix taken, then without it.
    fn word(&self, at: usize, body: impl Fn(&Self, usize) -> Option<usize>) -> Option<usize> {
        if self.has(at, PREFIX)
            && let Some(end) = body(self, at + 1)
        {
            return Some(end);
        }
        body(self, at)
    }

    /// End of the match starting at `at`, or `None` if no branch matches.
    fn match_at(&self, at: usize) -> Option<usize> {
        if let Some(end) = self.word(at, Self::lower_word) {
            return Some(end);
        }
        if let Some(end) = self.word(at, Self::upper_word) {
            return Some(end);
        }
        let digits = self.run(at, NUMBER).min(3);
        if digits > 0 {
            return Some(at + digits);
        }
        // ` ?[^\s\p{L}\p{N}]+[\r\n/]*`, all atomic.
        let start = if self.chars[at] == ' ' { at + 1 } else { at };
        let punct = self.run(start, PUNCT);
        if punct > 0 {
            let mut end = start + punct;
            while matches!(self.chars.get(end), Some('\r' | '\n' | '/')) {
                end += 1;
            }
            return Some(end);
        }
        let spaces = self.run(at, SPACE);
        if spaces == 0 {
            return None;
        }
        // `\s*[\r\n]+`: see the module documentation for the backtrack.
        if let Some(first) = (at..at + spaces).find(|&i| self.is_newline(i)) {
            let mut end = first;
            while self.is_newline(end) {
                end += 1;
            }
            return Some(end);
        }
        // `\s+(?!\S)`, then `\s+`.
        let end = at + spaces;
        if end == self.len() || spaces < 2 {
            return Some(end);
        }
        Some(end - 1)
    }
}

/// Calls `piece` with each pre-token of `text`, in order.
pub(crate) fn split<'t>(text: &'t str, mut piece: impl FnMut(&'t str)) {
    let (offsets, chars): (Vec<usize>, Vec<char>) = text.char_indices().unzip();
    let flags: Vec<u8> = chars.iter().map(|&c| flags(c)).collect();
    let matcher = Matcher {
        chars: &chars,
        flags: &flags,
    };
    let byte = |i: usize| offsets.get(i).copied().unwrap_or(text.len());
    let mut at = 0;
    while at < chars.len() {
        match matcher.match_at(at) {
            Some(end) => {
                piece(&text[byte(at)..byte(end)]);
                at = end;
            }
            // regexp2 resumes scanning at the next rune, so a rune no branch
            // matches (only U+007F, see PREFIX_ASCII) yields no token.
            None => at += 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pieces(text: &str) -> Vec<&str> {
        let mut out = Vec::new();
        split(text, |p| out.push(p));
        out
    }

    #[test]
    fn words_and_contractions() {
        assert_eq!(
            pieces("Hello world, I'm HERE'S it'ſ"),
            ["Hello", " world", ",", " I'm", " HERE'S", " it'ſ"]
        );
        assert_eq!(pieces("CamelCase XMLHttp"), ["Camel", "Case", " XMLHttp"]);
        assert_eq!(pieces("you'LL we'Ve x'q"), ["you'LL", " we'Ve", " x", "'q"]);
    }

    #[test]
    fn numbers_and_punctuation() {
        assert_eq!(pieces("12345 x"), ["123", "45", " x"]);
        assert_eq!(pieces("a //\n\nb"), ["a", " //\n\n", "b"]);
        assert_eq!(pieces("!!!?"), ["!!!?"]);
    }

    #[test]
    fn whitespace() {
        assert_eq!(pieces("a   b"), ["a", "  ", " b"]);
        assert_eq!(pieces("a  "), ["a", "  "]);
        assert_eq!(pieces("a\n\nb"), ["a", "\n\n", "b"]);
        // regexp2cg backtracks to the first newline of the run.
        assert_eq!(pieces(" \n \n x"), [" \n", " \n", " x"]);
    }

    #[test]
    fn delete_is_dropped() {
        assert_eq!(pieces("a\u{7f}b"), ["a", "b"]);
        assert_eq!(pieces("\u{7f}'ll"), ["'ll"]);
        assert_eq!(pieces("x\u{7f}\u{7f} y"), ["x", " y"]);
    }

    #[test]
    fn marks() {
        assert_eq!(pieces("\u{301}A"), ["\u{301}", "A"]);
        assert_eq!(pieces("e\u{301}te\u{301}"), ["e\u{301}te\u{301}"]);
    }
}
