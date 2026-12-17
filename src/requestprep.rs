//! Port of Go package `internal/requestprep`: the shared catalog/model/translation step used by
//! both Messages generation and offline token counting.

use crate::anthropic::MessageRequest;
use crate::catalog::Catalog;
use crate::model::{self, Selection};
use crate::translate::{self, Options, TranslateError, TranslateResult};
use std::fmt;

/// One catalog-grounded, fully translated request.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Prepared {
    pub selection: Selection,
    pub translation: TranslateResult,
}

/// A preparation failure. `Display` is Go's wrapped error text.
#[derive(Clone, Debug)]
pub enum PrepareError {
    /// `prepare request: resolve model: <model error>`.
    Resolve(model::Error),
    /// `prepare request: translate: <translate error>`.
    Translate(TranslateError),
}

impl fmt::Display for PrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PrepareError::Resolve(err) => write!(f, "prepare request: resolve model: {err}"),
            PrepareError::Translate(err) => write!(f, "prepare request: translate: {err}"),
        }
    }
}

impl std::error::Error for PrepareError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PrepareError::Resolve(err) => Some(err),
            PrepareError::Translate(err) => Some(err),
        }
    }
}

/// Resolves the Anthropic-facing model ID and translates the complete stateless request.
/// `default_model` is the owner-selected `CLODEX_MODEL` value; `prompt_cache_key` should be the
/// stable Claude session ID when available.
///
/// Go's nil-request error cannot occur: the request is a reference.
pub fn prepare(
    cat: &Catalog,
    req: &MessageRequest,
    default_model: &str,
    prompt_cache_key: &str,
) -> Result<Prepared, PrepareError> {
    // Go's boundedInt is the identity for int64 on 64-bit platforms.
    let thinking_budget = req
        .thinking
        .as_ref()
        .map_or(0, |thinking| thinking.budget_tokens.max(0));
    let effort = req
        .output_config
        .as_ref()
        .map_or("", |config| config.effort.as_str());
    let selection =
        model::resolve_with_effort(cat, &req.model, default_model, effort, thinking_budget)
            .map_err(PrepareError::Resolve)?;
    let translation = translate::translate_request(
        req,
        &selection,
        &Options {
            prompt_cache_key: prompt_cache_key.to_string(),
        },
    )
    .map_err(PrepareError::Translate)?;
    Ok(Prepared {
        selection,
        translation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anthropic::{OutputConfig, decode_count_tokens_request, decode_request};
    use crate::catalog::load_fallback;
    use crate::translate::{
        WARNING_MAX_TOKENS_UNSUPPORTED, WARNING_THINKING_TYPE_UNSUPPORTED, Warning,
    };

    fn warning_count(warnings: &[Warning], kind: &str) -> usize {
        warnings
            .iter()
            .find(|w| w.kind == kind)
            .map_or(0, |w| w.count)
    }

    #[test]
    fn prepare_uses_one_catalog_grounded_path_for_messages_and_counting() {
        let cat = load_fallback().unwrap();
        let message = decode_request(
            br#"{
		"model":"claude-opus-4-8","max_tokens":32000,
		"messages":[{"role":"user","content":"hello"}],
		"thinking":{"type":"enabled","budget_tokens":20000}
	}"#,
        )
        .unwrap();
        let count = decode_count_tokens_request(
            br#"{
		"model":"claude-opus-4-8",
		"messages":[{"role":"user","content":"hello"}],
		"thinking":{"type":"enabled","budget_tokens":20000}
	}"#,
        )
        .unwrap();
        let message_prepared = prepare(&cat, &message, "gpt-5.6-sol:medium", "session-1")
            .unwrap_or_else(|err| panic!("Prepare(message) error = {err}"));
        let count_prepared = prepare(&cat, &count, "gpt-5.6-sol:medium", "session-1")
            .unwrap_or_else(|err| panic!("Prepare(count) error = {err}"));
        assert_eq!(message_prepared.selection.model.slug, "gpt-5.6-sol");
        assert_eq!(message_prepared.selection.effort, "medium");
        let (c, m) = (&count_prepared.selection, &message_prepared.selection);
        assert!(
            c.model.slug == m.model.slug
                && c.effort == m.effort
                && c.service_tier == m.service_tier
                && c.fast == m.fast,
            "count selection = {c:?}, want {m:?}"
        );
        assert_eq!(
            count_prepared.translation.request.prompt_cache_key,
            "session-1"
        );
        assert_eq!(
            warning_count(
                &message_prepared.translation.warnings,
                WARNING_MAX_TOKENS_UNSUPPORTED
            ),
            1
        );
        assert_eq!(
            warning_count(
                &count_prepared.translation.warnings,
                WARNING_MAX_TOKENS_UNSUPPORTED
            ),
            0
        );
    }

    #[test]
    fn prepare_disabled_thinking_still_emits_catalog_reasoning() {
        let cat = load_fallback().unwrap();
        let req = decode_request(
            br#"{
		"model":"gpt-5.6-sol","max_tokens":1,
		"messages":[{"role":"user","content":"x"}],
		"thinking":{"type":"disabled"}
	}"#,
        )
        .unwrap();
        let prepared = prepare(&cat, &req, "gpt-5.6-sol", "").unwrap();
        let reasoning = prepared.translation.request.reasoning.as_ref();
        assert!(
            !prepared.selection.effort.is_empty()
                && reasoning.is_some_and(|r| !r.effort.is_empty()),
            "disabled thinking omitted reasoning: {:?} {reasoning:?}",
            prepared.selection
        );
        assert_eq!(
            warning_count(
                &prepared.translation.warnings,
                WARNING_THINKING_TYPE_UNSUPPORTED
            ),
            1
        );
    }

    #[test]
    fn prepare_maps_output_config_effort_without_overriding_model_suffix() {
        let cat = load_fallback().unwrap();
        for (model, want) in [
            ("claude-opus-4-8", "high"),
            ("gpt-6.2-sol[1m]", "high"),
            ("anthropic-clodex-gpt-6.2-sol:low[1m]", "low"),
        ] {
            let req = decode_request(
                format!(
                    r#"{{
				"model":"{model}","max_tokens":32000,
				"messages":[{{"role":"user","content":"hello"}}],
				"thinking":{{"type":"enabled","budget_tokens":2048}},
				"output_config":{{"effort":"high"}}
			}}"#
                )
                .as_bytes(),
            )
            .unwrap();
            let prepared = prepare(&cat, &req, "gpt-6.2-sol:medium", "").unwrap();
            assert_eq!(prepared.selection.effort, want, "{model}");
            assert_eq!(
                prepared
                    .translation
                    .request
                    .reasoning
                    .as_ref()
                    .map(|r| r.effort.as_str()),
                Some(want),
                "{model}"
            );
        }
    }

    #[test]
    fn prepare_maps_huge_thinking_budget_without_integer_overflow() {
        let cat = load_fallback().unwrap();
        let req = decode_count_tokens_request(
            br#"{
		"model":"gpt-5.6-sol","messages":[{"role":"user","content":"x"}],
		"thinking":{"type":"enabled","budget_tokens":9223372036854775807}
	}"#,
        )
        .unwrap();
        let prepared = prepare(&cat, &req, "gpt-5.6-sol", "").unwrap();
        assert_eq!(prepared.selection.effort, "ultra");
    }

    #[test]
    fn prepare_returns_honest_model_and_translation_failures() {
        let cat = load_fallback().unwrap();
        let req = MessageRequest {
            model: "gpt-5.6-sol:minimal".into(),
            ..MessageRequest::default()
        };
        let err = prepare(&cat, &req, "gpt-5.6-sol:medium", "").unwrap_err();
        assert!(err.to_string().contains("minimal"), "{err}");
        assert!(
            err.to_string()
                .starts_with("prepare request: resolve model: "),
            "{err}"
        );
    }

    #[test]
    fn astra_effort_aliases() {
        let cat = load_fallback().unwrap();
        for (id, wire) in [
            ("gpt-6.3-astra:persistent:fast", "disabled"),
            ("gpt-6.3-astra:ultra:fast", "xhigh"),
            ("gpt-6.3-astra:max:fast", "max"),
            ("gpt-6-sol:ultra:fast", "max"),
        ] {
            let req = MessageRequest {
                model: id.into(),
                output_config: Some(OutputConfig {
                    effort: "low".into(),
                    ..OutputConfig::default()
                }),
                ..MessageRequest::default()
            };
            let got = prepare(&cat, &req, "gpt-6.2-sol", "").unwrap();
            let request = &got.translation.request;
            assert!(
                got.selection.canonical_id() == id
                    && request.reasoning.as_ref().map(|r| r.effort.as_str()) == Some(wire)
                    && request.service_tier == "priority",
                "{id} resolved to {} with reasoning {:?} and tier {}",
                got.selection.canonical_id(),
                request.reasoning,
                request.service_tier
            );
        }
    }

    #[test]
    fn audio_input_and_tool_result() {
        let cat = load_fallback().unwrap();
        let block = r#"{"type":"audio","source":{"type":"base64","media_type":"audio/wav","data":"UklGRg=="}}"#;
        for content in [
            block.to_string(),
            format!(r#"{{"type":"tool_result","tool_use_id":"call_1","content":[{block}]}}"#),
        ] {
            let mut req = decode_request(
                format!(
                    r#"{{"model":"gpt-6.3-astra","max_tokens":80,"messages":[{{"role":"user","content":[{content}]}}]}}"#
                )
                .as_bytes(),
            )
            .unwrap();
            let prepared = prepare(&cat, &req, "gpt-6.2-sol", "").unwrap();
            let wire = prepared.translation.request.marshal();
            assert!(
                wire.contains(
                    r#""type":"input_audio","audio_url":"data:audio/wav;base64,UklGRg==""#
                ),
                "audio: {wire}"
            );
            req.model = "gpt-6.2-sol".into();
            let err = prepare(&cat, &req, "gpt-6.2-sol", "").unwrap_err();
            assert!(
                err.to_string().contains("does not support audio"),
                "audio on text/image model: {err}"
            );
            assert!(err.to_string().starts_with("prepare request: translate: "));
        }
    }
}
