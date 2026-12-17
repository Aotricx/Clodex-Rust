//! Inline audio estimates (Go `audio.go`).

use super::divide_ceil;
use crate::codexwire::InputAudio;
use crate::encoding::STD_ENCODING;

/// The live catalog does not specify audio tokenization. Two WAV probes
/// differed by 188 tokens for 9.41 additional seconds. Estimate 20/s and
/// count the JSON envelope separately. Never tokenize the base64 payload.
pub(super) fn sanitize_audio(item: &InputAudio) -> (InputAudio, usize) {
    let Some((prefix, encoded)) = item.audio_url.split_once(',') else {
        return (item.clone(), 0);
    };
    if !prefix.starts_with("data:audio/") {
        return (item.clone(), 0);
    }
    let sanitized = InputAudio {
        audio_url: format!("{prefix},"),
    };
    let Ok(data) = STD_ENCODING.decode(encoded) else {
        return (sanitized, 0);
    };
    if prefix == "data:audio/wav;base64" {
        let (size, rate) = wave_size(&data);
        if rate > 0 {
            return (sanitized, divide_ceil(size * 20, rate));
        }
        return (sanitized, divide_ceil(data.len(), 1600)); // 16 kHz mono PCM16
    }
    (sanitized, mp3_tokens(&data))
}

fn le32(data: &[u8]) -> usize {
    u32::from_le_bytes(data[..4].try_into().expect("4 bytes")) as usize
}

/// Returns (data chunk size, sample-byte rate) of a RIFF/WAVE file, or (0, 0).
fn wave_size(data: &[u8]) -> (usize, usize) {
    if data.len() < 12 || &data[..4] != b"RIFF" || &data[8..12] != b"WAVE" {
        return (0, 0);
    }
    let mut rate = 0;
    let mut data = &data[12..];
    while data.len() >= 8 {
        let n = le32(&data[4..8]);
        if n > data.len() - 8 {
            break;
        }
        match &data[..4] {
            b"fmt " if n >= 16 => rate = le32(&data[16..20]),
            b"data" => return (n, rate),
            _ => {}
        }
        if 8 + n == data.len() {
            break;
        }
        // Chunks are word aligned; a missing pad byte ends the scan.
        let Some(rest) = data.get(8 + n + n % 2..) else {
            break;
        };
        data = rest;
    }
    (0, 0)
}

/// Count Layer III frames so variable bitrate recordings scale with duration.
/// Skip ID3 metadata, which does not contribute any samples.
fn mp3_tokens(mut data: &[u8]) -> usize {
    if data.len() >= 10 && &data[..3] == b"ID3" {
        let size = data[6..10]
            .iter()
            .fold(0usize, |size, &b| size << 7 | usize::from(b & 127));
        data = &data[data.len().min(size + 10)..];
    }
    let mut seconds = 0f64;
    while data.len() >= 4 && data[0] == 0xff && data[1] & 0xe6 == 0xe2 {
        let version = data[1] >> 3 & 3;
        let mut rate = [44100, 48000, 32000, 0][usize::from(data[2] >> 2 & 3)];
        let idx = usize::from(data[2] >> 4);
        if version == 1 || rate == 0 || idx == 0 || idx == 15 {
            break;
        }
        let mut kbps = [
            0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
        ][idx];
        let mut samples = 1152;
        if version != 3 {
            kbps = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160][idx];
            samples = 576;
            rate /= 2;
            if version == 0 {
                rate /= 2;
            }
        }
        let frame = samples * 125 * kbps / rate + usize::from(data[2] >> 1 & 1);
        if frame > data.len() {
            break;
        }
        seconds += samples as f64 / rate as f64;
        data = &data[frame..];
    }
    if seconds == 0.0 {
        return divide_ceil(data.len(), 800); // 128 kb/s fallback
    }
    (seconds * 20.0 + 0.5) as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codexwire::{ContentItem, FunctionOutputContentItem, Message};
    use crate::tokenizer::{sanitize_function_output_content, sanitize_message};

    #[test]
    fn audio_counting_uses_duration() {
        let mut wav = vec![0u8; 44 + 44100 * 4];
        wav[..16].copy_from_slice(b"RIFF....WAVEfmt ");
        wav[16..20].copy_from_slice(&16u32.to_le_bytes());
        wav[28..32].copy_from_slice(&(44100u32 * 4).to_le_bytes());
        wav[36..40].copy_from_slice(b"data");
        wav[40..44].copy_from_slice(&(44100u32 * 4).to_le_bytes());
        let mut mp3 = vec![0u8; 384 * 42];
        for frame in mp3.chunks_mut(384) {
            frame[..4].copy_from_slice(&[0xff, 0xfb, 0x94, 0]);
        }
        for (mime, data) in [("wav", wav), ("mpeg", mp3)] {
            let prefix = format!("data:audio/{mime};base64,");
            let audio = InputAudio {
                audio_url: format!("{prefix}{}", STD_ENCODING.encode(&data)),
            };
            let (msg, n) = sanitize_message(&Message {
                role: String::new(),
                content: vec![ContentItem::InputAudio(audio.clone())],
            });
            let (tool, m) =
                sanitize_function_output_content(&[FunctionOutputContentItem::InputAudio(audio)]);
            let ContentItem::InputAudio(msg_audio) = &msg.content[0] else {
                panic!("{mime}: message content changed type");
            };
            let FunctionOutputContentItem::InputAudio(tool_audio) = &tool[0] else {
                panic!("{mime}: tool content changed type");
            };
            assert!(
                n == 20
                    && m == 20
                    && msg_audio.audio_url == prefix
                    && tool_audio.audio_url == prefix,
                "{mime} counts {n}/{m}"
            );
        }
    }
}
