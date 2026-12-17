//! Port of Go package `internal/stopscan`: truncates streamed text at
//! Anthropic stop sequences when the concrete Codex backend cannot enforce
//! them.

/// Text safe to emit and, on the matching feed, the stop sequence.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanResult {
    pub text: String,
    pub matched: String,
}

/// Error returned by [`Scanner::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopScanError {
    EmptyStopSequence,
}

impl std::fmt::Display for StopScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StopScanError::EmptyStopSequence => f.write_str("stop sequence must not be empty"),
        }
    }
}

impl std::error::Error for StopScanError {}

/// Retains only the suffix that could begin a future stop sequence.
#[derive(Debug, Clone, Default)]
pub struct Scanner {
    stops: Vec<String>,
    max_stop: usize,
    buffer: String,
    matched: String,
    stopped: bool,
    finished: bool,
}

impl Scanner {
    /// Constructs one scanner. Empty stop sequences are ambiguous and rejected.
    pub fn new<S: AsRef<str>>(stops: &[S]) -> Result<Self, StopScanError> {
        let mut scanner = Scanner {
            stops: stops.iter().map(|s| s.as_ref().to_owned()).collect(),
            ..Scanner::default()
        };
        for stop in &scanner.stops {
            if stop.is_empty() {
                return Err(StopScanError::EmptyStopSequence);
            }
            scanner.max_stop = scanner.max_stop.max(stop.len());
        }
        Ok(scanner)
    }

    /// Adds one upstream text delta and returns only bytes proven not to be
    /// part of a stop sequence. Input order breaks ties for identical match
    /// offsets.
    pub fn feed(&mut self, delta: &str) -> ScanResult {
        if self.stopped || self.finished {
            return ScanResult::default();
        }
        if self.stops.is_empty() {
            return ScanResult {
                text: delta.to_owned(),
                matched: String::new(),
            };
        }
        self.buffer.push_str(delta);
        if let Some(result) = self.commit_match(true) {
            return result;
        }

        let retained = self.longest_possible_prefix_suffix();
        let safe = self.buffer.len() - retained;
        let rest = self.buffer.split_off(safe);
        let text = std::mem::replace(&mut self.buffer, rest);
        ScanResult {
            text,
            matched: String::new(),
        }
    }

    /// Flushes a nonmatching retained suffix. A matched scanner emits none.
    pub fn finish(&mut self) -> ScanResult {
        if self.stopped || self.finished {
            return ScanResult::default();
        }
        self.finished = true;
        if let Some(result) = self.commit_match(false) {
            return result;
        }
        ScanResult {
            text: std::mem::take(&mut self.buffer),
            matched: String::new(),
        }
    }

    /// Whether a stop sequence matched.
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    /// The matched stop sequence, or "" when none matched.
    pub fn matched(&self) -> &str {
        &self.matched
    }

    /// Takes the leftmost complete stop. When `hold_pending`, a match that is
    /// still a prefix of a longer stop (or sits inside one that could complete
    /// earlier) is retained so later bytes can agree with a one-shot feed.
    fn commit_match(&mut self, hold_pending: bool) -> Option<ScanResult> {
        let mut best: Option<(usize, usize)> = None; // (offset, index)
        for (i, stop) in self.stops.iter().enumerate() {
            if let Some(offset) = self.buffer.find(stop.as_str())
                && best.is_none_or(|(best_offset, _)| offset < best_offset)
            {
                best = Some((offset, i));
            }
        }
        let (match_offset, match_index) = best?;
        if hold_pending && self.could_override(match_offset, match_index) {
            return None;
        }
        self.buffer.truncate(match_offset);
        let text = std::mem::take(&mut self.buffer);
        self.matched = self.stops[match_index].clone();
        self.stopped = true;
        Some(ScanResult {
            text,
            matched: self.matched.clone(),
        })
    }

    fn could_override(&self, match_offset: usize, match_index: usize) -> bool {
        let buffer = self.buffer.as_bytes();
        for (i, stop) in self.stops.iter().enumerate() {
            // Only a proper prefix can still grow into a competing stop.
            let first = (buffer.len() + 1).saturating_sub(stop.len());
            for start in first..=match_offset {
                if !stop.as_bytes().starts_with(&buffer[start..]) {
                    continue;
                }
                if start < match_offset || i < match_index {
                    return true;
                }
            }
        }
        false
    }

    fn longest_possible_prefix_suffix(&self) -> usize {
        let buffer = self.buffer.as_bytes();
        let limit = buffer.len().min(self.max_stop.saturating_sub(1));
        for length in (1..=limit).rev() {
            let suffix = &buffer[buffer.len() - length..];
            if self
                .stops
                .iter()
                .any(|stop| stop.as_bytes().starts_with(suffix))
            {
                return length;
            }
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scanner_matches_within_and_across_deltas() {
        struct Case {
            name: &'static str,
            stops: &'static [&'static str],
            chunks: &'static [&'static str],
            want_output: &'static str,
            want_match: &'static str,
        }
        let cases = [
            Case {
                name: "within",
                stops: &["STOP"],
                chunks: &["before STOP after"],
                want_output: "before ",
                want_match: "STOP",
            },
            Case {
                name: "across",
                stops: &["<END>"],
                chunks: &["before <E", "ND> after"],
                want_output: "before ",
                want_match: "<END>",
            },
            Case {
                name: "overlapping earliest",
                stops: &["bc", "abc"],
                chunks: &["zabc"],
                want_output: "z",
                want_match: "abc",
            },
            Case {
                name: "request order breaks exact tie",
                stops: &["END", "END"],
                chunks: &["aEND"],
                want_output: "a",
                want_match: "END",
            },
            Case {
                name: "same offset distinct stops request order",
                stops: &["EN", "END"],
                chunks: &["xEND"],
                want_output: "x",
                want_match: "EN",
            },
            Case {
                name: "same offset longer first",
                stops: &["END", "EN"],
                chunks: &["xEND"],
                want_output: "x",
                want_match: "END",
            },
            Case {
                name: "unicode",
                stops: &["🛑終"],
                chunks: &["alpha 🛑", "終 omega"],
                want_output: "alpha ",
                want_match: "🛑終",
            },
        ];
        for case in cases {
            let mut scanner = Scanner::new(case.stops).unwrap();
            let mut output = String::new();
            for chunk in case.chunks {
                output += &scanner.feed(chunk).text;
            }
            output += &scanner.finish().text;
            assert!(
                output == case.want_output
                    && scanner.matched() == case.want_match
                    && scanner.stopped(),
                "{}: output/match/stopped = {:?}/{:?}/{}, want {:?}/{:?}/true",
                case.name,
                output,
                scanner.matched(),
                scanner.stopped(),
                case.want_output,
                case.want_match
            );
        }
    }

    #[test]
    fn scanner_flushes_safe_prefixes_and_finish_tail() {
        let mut scanner = Scanner::new(&["STOP", "START"]).unwrap();
        let first = scanner.feed("hello ST");
        assert!(
            first.text == "hello " && first.matched.is_empty(),
            "first = {first:?}"
        );
        let second = scanner.feed("ill going");
        assert!(
            second.text == "STill going" && second.matched.is_empty(),
            "second = {second:?}"
        );
        let finished = scanner.finish();
        assert!(
            finished.text.is_empty() && !scanner.stopped(),
            "finish = {finished:?}, stopped={}",
            scanner.stopped()
        );
    }

    #[test]
    fn scanner_no_stops_passes_through_immediately() {
        let mut scanner = Scanner::new::<&str>(&[]).unwrap();
        let result = scanner.feed("everything");
        assert!(
            result.text == "everything" && result.matched.is_empty(),
            "Feed = {result:?}"
        );
    }

    #[test]
    fn scanner_stops_permanently_at_first_match() {
        let mut scanner = Scanner::new(&["END", "STOP"]).unwrap();
        let first = scanner.feed("one END two STOP");
        let second = scanner.feed("ignored");
        let finish = scanner.finish();
        assert!(
            first.text == "one "
                && first.matched == "END"
                && second == ScanResult::default()
                && finish == ScanResult::default(),
            "results = {first:?} / {second:?} / {finish:?}"
        );
    }

    #[test]
    fn scanner_rejects_empty_stop_sequence() {
        assert_eq!(
            Scanner::new(&["END", ""]).unwrap_err(),
            StopScanError::EmptyStopSequence
        );
        assert_eq!(
            StopScanError::EmptyStopSequence.to_string(),
            "stop sequence must not be empty"
        );
    }

    #[test]
    fn scanner_one_shot_agrees_with_byte_feeds_for_overlapping_stops() {
        struct Case {
            name: &'static str,
            stops: &'static [&'static str],
            input: &'static str,
            want_text: &'static str,
            want_match: &'static str,
        }
        let cases = [
            Case {
                name: "shorter interior stop",
                stops: &["cd", "abcdef"],
                input: "abcdef",
                want_text: "",
                want_match: "abcdef",
            },
            Case {
                name: "shorter prefix of longer",
                stops: &["END", "EN"],
                input: "xEND",
                want_text: "x",
                want_match: "END",
            },
        ];
        for case in cases {
            let mut one_shot = Scanner::new(case.stops).unwrap();
            let one_text = one_shot.feed(case.input).text + &one_shot.finish().text;

            let mut byte_scanner = Scanner::new(case.stops).unwrap();
            let mut byte_text = String::new();
            for i in 0..case.input.len() {
                byte_text += &byte_scanner.feed(&case.input[i..i + 1]).text;
            }
            byte_text += &byte_scanner.finish().text;

            assert!(
                one_text == case.want_text
                    && one_shot.matched() == case.want_match
                    && one_shot.stopped(),
                "{}: one-shot output/match/stopped = {:?}/{:?}/{}, want {:?}/{:?}/true",
                case.name,
                one_text,
                one_shot.matched(),
                one_shot.stopped(),
                case.want_text,
                case.want_match
            );
            assert!(
                byte_text == one_text
                    && byte_scanner.matched() == one_shot.matched()
                    && byte_scanner.stopped() == one_shot.stopped(),
                "{}: 1-byte output/match/stopped = {:?}/{:?}/{}, one-shot = {:?}/{:?}/{}",
                case.name,
                byte_text,
                byte_scanner.matched(),
                byte_scanner.stopped(),
                one_text,
                one_shot.matched(),
                one_shot.stopped()
            );
        }
    }
}
