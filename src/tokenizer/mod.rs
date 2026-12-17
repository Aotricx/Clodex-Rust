//! Port of Go package `internal/tokenizer`: counts model-visible translated
//! Codex request content with an offline o200k_base tokenizer.

mod audio;
mod image;
pub mod o200k;
mod split;

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use crate::codexwire::{
    ContentItem, FunctionCallOutput, FunctionOutput, FunctionOutputContentItem, InputImage,
    InputItem, Message, Request,
};
use crate::crypto::sha256;
use crate::json;

/// Codex 0.144.6 uses this conservative estimate only when an inline image's
/// dimensions cannot be decoded locally.
const CODEX_RESIZED_IMAGE_TOKENS: usize = 1844;
const CODEX_ORIGINAL_PATCH_SIZE: usize = 32;
const CODEX_ORIGINAL_MAX_PATCHES: usize = 10_000;

/// Go's `math.MaxInt` on 64-bit targets: counts saturate or overflow here.
const MAX_INT: usize = i64::MAX as usize;

/// Most cached text digests kept before the cache is cleared.
const MAX_COUNTS: usize = 4096;

/// A request count failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CountError {
    /// The total exceeded Go's `math.MaxInt`.
    Overflow,
}

impl fmt::Display for CountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CountError::Overflow => f.write_str("tokenizer: token count overflow"),
        }
    }
}

impl std::error::Error for CountError {}

/// An offline o200k_base request counter, safe for concurrent use.
pub struct Counter {
    /// Follow-up turns replay most of the same history. Keep only digests
    /// and exact text counts, never prompts or the serialized input.
    counts: Mutex<HashMap<[u8; 32], usize>>,
}

impl Default for Counter {
    fn default() -> Self {
        Counter::new()
    }
}

impl Counter {
    /// Constructs a counter from the embedded o200k_base vocabulary.
    /// Construction performs no file or network access.
    pub fn new() -> Counter {
        o200k::preload();
        Counter {
            counts: Mutex::new(HashMap::new()),
        }
    }

    /// Counts only translated model-visible semantics: instructions, ordered
    /// input items, and tools. Transport/model controls, including the prompt
    /// cache key produced from Anthropic cache_control markers, add no tokens.
    ///
    /// The item boundary and image rules adapt the pinned Codex 0.144.6
    /// estimator: codex-rs/core/src/context_manager/history.rs:171-184,519-575,580-688
    /// and codex-rs/utils/string/src/truncate.rs:71-83. Unlike that coarse
    /// byte counter, textual content and serialized structure use exact
    /// o200k_base tokenization.
    pub fn count_request(&self, request: &Request) -> Result<usize, CountError> {
        let mut total = self.count_text(&request.instructions);
        for item in &request.input {
            total = add_tokens(total, self.count_input_item(item)?)?;
        }
        for tool in request.tools.iter().flatten() {
            total = add_tokens(total, self.count_json(&tool.to_json()))?;
        }
        Ok(total)
    }

    fn count_input_item(&self, item: &InputItem) -> Result<usize, CountError> {
        if let InputItem::Reasoning(reasoning) = item
            && let Some(encrypted) = &reasoning.encrypted_content
        {
            return Ok(encoded_reasoning_tokens(encrypted.len()));
        }
        let (sanitized, estimate) = sanitize_input_item(item);
        add_tokens(self.count_json(&sanitized), estimate)
    }

    fn count_json(&self, value: &json::Value) -> usize {
        self.count_text(&json::to_string(value))
    }

    fn count_text(&self, text: &str) -> usize {
        if text.is_empty() {
            return 0;
        }
        let key = sha256(text);
        if let Some(&count) = self.lock().get(&key) {
            return count;
        }
        // Tokenize outside the lock so unrelated conversations can progress.
        let count = o200k::count(text);
        let mut counts = self.lock();
        if counts.len() >= MAX_COUNTS {
            counts.clear();
        }
        counts.insert(key, count);
        count
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], usize>> {
        self.counts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn encoded_reasoning_tokens(encoded_length: usize) -> usize {
    // Codex estimates decoded model-visible bytes as base64 length * 3/4,
    // less a fixed 650-byte encryption overhead, then ceil(bytes/4).
    let decoded_bytes = saturating_multiply(encoded_length, 3) / 4;
    if decoded_bytes <= 650 {
        return 0;
    }
    divide_ceil(decoded_bytes - 650, 4)
}

/// The model-visible JSON of `item` with inline media payloads removed,
/// plus the estimated tokens of those payloads.
fn sanitize_input_item(item: &InputItem) -> (json::Value, usize) {
    match item {
        InputItem::Message(message) => {
            let (message, tokens) = sanitize_message(message);
            (message.to_json(), tokens)
        }
        InputItem::FunctionCallOutput(output) => {
            let (output, tokens) = sanitize_function_call_output(output);
            (output.to_json(), tokens)
        }
        _ => (item.to_json(), 0),
    }
}

fn sanitize_message(message: &Message) -> (Message, usize) {
    let mut tokens = 0;
    let content = message
        .content
        .iter()
        .map(|item| {
            let (item, estimate) = match item {
                ContentItem::InputAudio(audio) => {
                    let (audio, estimate) = audio::sanitize_audio(audio);
                    (ContentItem::InputAudio(audio), estimate)
                }
                ContentItem::InputImage(image) => {
                    let (image, estimate) = sanitize_image(image);
                    (ContentItem::InputImage(image), estimate)
                }
                other => (other.clone(), 0),
            };
            tokens = saturating_add(tokens, estimate);
            item
        })
        .collect();
    (
        Message {
            role: message.role.clone(),
            content,
        },
        tokens,
    )
}

fn sanitize_function_call_output(output: &FunctionCallOutput) -> (FunctionCallOutput, usize) {
    match &output.output {
        FunctionOutput::Content(content) => {
            let (content, tokens) = sanitize_function_output_content(content);
            let output = FunctionCallOutput {
                call_id: output.call_id.clone(),
                output: FunctionOutput::Content(content),
            };
            (output, tokens)
        }
        FunctionOutput::Text(_) => (output.clone(), 0),
    }
}

fn sanitize_function_output_content(
    content: &[FunctionOutputContentItem],
) -> (Vec<FunctionOutputContentItem>, usize) {
    let mut tokens = 0;
    let sanitized = content
        .iter()
        .map(|item| {
            let (item, estimate) = match item {
                FunctionOutputContentItem::InputAudio(audio) => {
                    let (audio, estimate) = audio::sanitize_audio(audio);
                    (FunctionOutputContentItem::InputAudio(audio), estimate)
                }
                FunctionOutputContentItem::InputImage(image) => {
                    let (image, estimate) = sanitize_image(image);
                    (FunctionOutputContentItem::InputImage(image), estimate)
                }
                FunctionOutputContentItem::EncryptedContent(encrypted) => (
                    FunctionOutputContentItem::EncryptedContent(Default::default()),
                    encoded_function_output_tokens(encrypted.encrypted_content.len()),
                ),
                other => (other.clone(), 0),
            };
            tokens = saturating_add(tokens, estimate);
            item
        })
        .collect();
    (sanitized, tokens)
}

fn encoded_function_output_tokens(encoded_length: usize) -> usize {
    // Codex replaces encrypted function output with ceil(encoded bytes * 9/16)
    // model-visible bytes before the same ceil(bytes/4) conversion.
    let visible_bytes = divide_ceil(saturating_multiply(encoded_length, 9), 16);
    divide_ceil(visible_bytes, 4)
}

fn sanitize_image(image_item: &InputImage) -> (InputImage, usize) {
    let Some((prefix, payload)) = inline_base64_image(&image_item.image_url) else {
        // Pinned Codex applies no image-body estimate to HTTP(S) URLs; their
        // serialized URL remains exact o200k text.
        return (image_item.clone(), 0);
    };
    let sanitized = InputImage {
        image_url: prefix.to_string(),
        detail: image_item.detail,
    };
    // The backend's live usage accounting follows the same 32px patch
    // geometry for decodable inline images at auto and original detail.
    // Using dimensions keeps count_tokens close to real usage while remaining
    // offline and deterministic. Retain Codex's conservative resized fallback
    // for malformed or unsupported image encodings.
    let tokens = image_patches(payload).unwrap_or(CODEX_RESIZED_IMAGE_TOKENS);
    (sanitized, tokens)
}

/// Go's `strings.EqualFold(s, target)` for an ASCII lowercase `target`:
/// besides ASCII case, simple folding maps U+017F to `s` and U+212A to `k`.
fn equal_fold_ascii(s: &str, target: &str) -> bool {
    let mut chars = s.chars();
    target.bytes().all(|t| {
        chars.next().is_some_and(|c| {
            let folded = match c {
                '\u{17F}' => 's',
                '\u{212A}' => 'k',
                c => c.to_ascii_lowercase(),
            };
            folded == char::from(t)
        })
    }) && chars.next().is_none()
}

/// Go's `strings.HasPrefix(strings.ToLower(s), "image/")`. U+0130 is the
/// only non-ASCII rune whose Go lowercase is in "image/" (it maps to `i`).
fn lower_has_image_prefix(s: &str) -> bool {
    let mut chars = s.chars();
    "image/".chars().all(|want| {
        chars.next().is_some_and(|c| {
            let lower = if c == '\u{130}' {
                'i'
            } else {
                c.to_ascii_lowercase()
            };
            lower == want
        })
    })
}

/// Splits a `data:image/...;base64,` URL into its prefix (through the comma)
/// and payload.
fn inline_base64_image(url: &str) -> Option<(&str, &str)> {
    if url.len() < 5 || !url.as_bytes()[..5].eq_ignore_ascii_case(b"data:") {
        return None;
    }
    let comma = url.find(',')?;
    let mut parts = url[5..comma].split(';');
    if !lower_has_image_prefix(parts.next().unwrap_or_default()) {
        return None;
    }
    if !parts.any(|parameter| equal_fold_ascii(parameter, "base64")) {
        return None;
    }
    Some((&url[..=comma], &url[comma + 1..]))
}

fn image_patches(payload: &str) -> Option<usize> {
    // The request decoder has already validated the base64. Decode only as
    // far as the image header instead of allocating the entire screenshot.
    let (width, height) = image::dimensions(payload)?;
    if width <= 0 || height <= 0 {
        return None;
    }
    let patches_wide = divide_ceil(width as usize, CODEX_ORIGINAL_PATCH_SIZE);
    let patches_high = divide_ceil(height as usize, CODEX_ORIGINAL_PATCH_SIZE);
    let patches = saturating_multiply(patches_wide, patches_high);
    Some(patches.min(CODEX_ORIGINAL_MAX_PATCHES))
}

fn add_tokens(total: usize, count: usize) -> Result<usize, CountError> {
    if total > MAX_INT - count.min(MAX_INT) || count > MAX_INT {
        return Err(CountError::Overflow);
    }
    Ok(total + count)
}

fn saturating_add(left: usize, right: usize) -> usize {
    if right > 0 && left > MAX_INT - right.min(MAX_INT) {
        return MAX_INT;
    }
    left + right
}

fn saturating_multiply(value: usize, multiplier: usize) -> usize {
    if value > 0 && multiplier > MAX_INT / value {
        return MAX_INT;
    }
    value * multiplier
}

fn divide_ceil(value: usize, divisor: usize) -> usize {
    value / divisor + (value % divisor).min(1)
}

#[cfg(test)]
mod tests;
