//! Port of `internal/translate/signature.go`: the versioned Clodex reasoning signature envelope.

use crate::encoding::RAW_URL_ENCODING;

const REASONING_SIGNATURE_PREFIX: &str = "clodex:codex:v1:";
const MAX_REASONING_ID_BYTES: usize = 4 << 10;
const MAX_ENCRYPTED_CONTENT_BYTES: usize = 8 << 20;

/// The opaque upstream state carried through an Anthropic thinking signature. `id` is preserved
/// in the signature even though stateless Codex requests deliberately omit response item IDs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReasoningReplay {
    pub id: String,
    pub encrypted_content: String,
}

/// Creates the versioned signature Claude Code will return unchanged on the next turn. `None`
/// means the upstream values are empty or exceed the explicit envelope bounds.
pub fn encode_reasoning_signature(replay: &ReasoningReplay) -> Option<String> {
    if replay.id.is_empty()
        || replay.id.len() > MAX_REASONING_ID_BYTES
        || replay.encrypted_content.is_empty()
        || replay.encrypted_content.len() > MAX_ENCRYPTED_CONTENT_BYTES
    {
        return None;
    }
    let encoded_id = RAW_URL_ENCODING.encode(replay.id.as_bytes());
    Some(format!(
        "{REASONING_SIGNATURE_PREFIX}{encoded_id}:{}",
        replay.encrypted_content
    ))
}

/// Accepts only Clodex's bounded v1 envelope.
pub fn decode_reasoning_signature(signature: &str) -> Option<ReasoningReplay> {
    let payload = signature.strip_prefix(REASONING_SIGNATURE_PREFIX)?;
    if payload.is_empty()
        || payload.len() > encoded_reasoning_id_limit() + 1 + MAX_ENCRYPTED_CONTENT_BYTES
    {
        return None;
    }
    let (encoded_id, encrypted) = payload.split_once(':')?;
    if encoded_id.is_empty()
        || encoded_id.len() > encoded_reasoning_id_limit()
        || encrypted.is_empty()
        || encrypted.len() > MAX_ENCRYPTED_CONTENT_BYTES
    {
        return None;
    }
    let id = RAW_URL_ENCODING.decode(encoded_id).ok()?;
    if id.is_empty() || id.len() > MAX_REASONING_ID_BYTES {
        return None;
    }
    Some(ReasoningReplay {
        id: super::go_string(&id),
        encrypted_content: encrypted.to_string(),
    })
}

fn encoded_reasoning_id_limit() -> usize {
    MAX_REASONING_ID_BYTES.div_ceil(3) * 4
}
