use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, SystemTime};

use super::discovery::{discovery_error_message, go_arch, go_os, parse_live_catalog};
use super::*;
use crate::auth::{Coordinator, Store};
use crate::http::testing::TestServer;
use crate::http::{ResponseWriter, ServerRequest};
use crate::json::{obj, quote};
use crate::oauth::{self, TokenSet};
use crate::testutil::{TempDir, synthetic_jwt};
use crate::util::{Cancel, parse_rfc3339};

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);

fn at(text: &str) -> SystemTime {
    parse_rfc3339(text).unwrap()
}

fn nanos(d: Duration) -> i64 {
    d.as_nanos() as i64
}

#[test]
fn constants() {
    assert_eq!(BACKEND_URL, "https://chatgpt.com/backend-api/codex");
    assert_eq!(CLIENT_VERSION, "0.177.3");
    assert_eq!(DEFAULT_TTL, 5 * MINUTE);
}

#[test]
fn load_fallback_exact_catalog() {
    let c = load_fallback().unwrap();
    assert_eq!(c.source, Source::Fallback);
    assert!(c.backend == BACKEND_URL && c.client_version == CLIENT_VERSION);
    assert_eq!(c.fetched_at, zero_time());

    struct Want {
        slug: &'static str,
        display: &'static str,
        description: &'static str,
        default_effort: &'static str,
        visibility: &'static str,
        efforts: Vec<&'static str>,
        priority: i64,
        context_window: i64,
        service_description: &'static str,
        default_service: &'static str,
    }
    let full = vec!["low", "medium", "high", "xhigh", "max", "ultra"];
    let up_to_max = full[..5].to_vec();
    let mut with_persistent = full.clone();
    with_persistent.push("persistent");
    #[rustfmt::skip]
    let want = [
        ("gpt-6.3-astra", "GPT-6.3-Astra", "Our most capable and intuitive model.", "low", "list", with_persistent.clone(), 2, 272000, "2x speed, increased usage", ""),
        ("gpt-6.2-sol", "GPT-6.2-Sol", "Fast, go-to model for coding and everyday work.", "medium", "list", full.clone(), 1, 500000, "2x speed, increased usage", ""),
        ("gpt-6.2-astra", "GPT-6.2-Astra", "Previous generation model for complex coding and professional work.", "low", "list", full.clone(), 3, 272000, "2x speed, increased usage", ""),
        ("gpt-reserve", "GPT-Reserve", "Fast and affordable agentic coding model.", "medium", "hide", up_to_max.clone(), 5, 272000, "1.5x speed, increased usage", "priority"),
        ("gpt-6.1-terra", "GPT-6.1 Terra", "Efficient model that excels at visual understanding and computer use.", "low", "list", full.clone(), 4, 500000, "1.5x speed", ""),
        ("gpt-6.1-sol", "GPT-6.1-Sol", "Previous generation model for coding and everyday work.", "medium", "list", full.clone(), 6, 500000, "2x speed, increased usage", ""),
        ("gpt-6-astra", "GPT-6-Astra", "Previous generation model for complex coding and professional work.", "medium", "list", full.clone(), 7, 272000, "2x speed, increased usage", ""),
        ("gpt-6-sol", "GPT-6-Sol", "Legacy model for coding and everyday work.", "medium", "list", full.clone(), 8, 272000, "1.5x speed", ""),
        ("gpt-6-luna", "GPT-6-Luna", "Fast and affordable model for easier tasks.", "medium", "list", up_to_max.clone(), 9, 272000, "1.5x speed", ""),
        ("gpt-5.6-sol", "GPT-5.6-Sol", "Legacy model for coding and everyday work.", "medium", "hide", full.clone(), 10, 272000, "1.5x speed, increased usage", ""),
        ("gpt-5.6-terra", "GPT-5.6-Terra", "Legacy balanced model for agentic coding.", "medium", "hide", full.clone(), 11, 272000, "1.5x speed, increased usage", ""),
        ("gpt-5.6-luna", "GPT-5.6-Luna", "Legacy fast model for simpler tasks.", "medium", "list", up_to_max.clone(), 12, 272000, "1.5x speed, increased usage", ""),
        ("codex-auto-review", "Codex Auto Review", "Automatic approval review model for Codex.", "medium", "hide", up_to_max.clone(), 13, 272000, "1.5x speed, increased usage", "priority"),
    ]
    .map(|(slug, display, description, default_effort, visibility, efforts, priority, context_window, service_description, default_service)| Want {
        slug, display, description, default_effort, visibility, efforts, priority, context_window, service_description, default_service,
    });
    assert_eq!(c.models.len(), want.len());
    for (m, w) in c.models.iter().zip(&want) {
        assert!(
            m.slug == w.slug
                && m.display_name == w.display
                && m.description == w.description
                && m.default_reasoning_level == w.default_effort
                && m.visibility == w.visibility
                && m.priority == w.priority
                && m.max_context_window == 872000
                && m.use_responses_lite,
            "model mismatch: {m:?}"
        );
        assert_eq!(m.context_window, w.context_window, "{}", m.slug);
        assert_eq!(m.effective_context_window_percent, 95, "{}", m.slug);
        assert_eq!(m.auto_compact_token_limit, None, "{}", m.slug);
        assert!(m.supports_parallel_tool_calls && m.supports_image_detail_original);
        let mut modalities = vec!["text", "image"];
        if m.slug == "gpt-6.3-astra" {
            modalities.push("audio");
        }
        assert_eq!(m.input_modalities, modalities, "{}", m.slug);
        let efforts: Vec<&str> = m
            .supported_reasoning_levels
            .iter()
            .map(|level| {
                assert!(!level.description.is_empty(), "{} {}", m.slug, level.effort);
                level.effort.as_str()
            })
            .collect();
        assert_eq!(efforts, w.efforts, "{}", m.slug);
        assert_eq!(m.additional_speed_tiers, ["fast"], "{}", m.slug);
        assert_eq!(
            m.service_tiers,
            [ServiceTier {
                id: "priority".into(),
                name: "Fast".into(),
                description: w.service_description.into()
            }],
            "{}",
            m.slug
        );
        assert_eq!(m.default_service_tier, w.default_service, "{}", m.slug);
        assert!(json::is_valid(m.raw.as_str()), "{} raw", m.slug);
    }
}

#[test]
fn fallback_contains_no_sensitive_fields() {
    reject_forbidden_fields(FALLBACK_JSON.as_bytes()).unwrap();
    for field in [
        "authorization",
        "token",
        "account",
        "email",
        "base_instructions",
        "instructions",
    ] {
        let data = format!(r#"{{"models":[{{"slug":"safe","{field}":"secret"}}]}}"#);
        let error = reject_forbidden_fields(data.as_bytes()).unwrap_err();
        assert!(error.to_string().contains(field), "{field}: {error}");
    }
}

#[test]
fn find() {
    let c = valid_catalog();
    assert_eq!(c.find("model-a").unwrap().slug, "model-a");
    assert!(c.find("missing").is_none());
}

#[test]
fn age() {
    let fetched = at("2026-07-21T12:00:00Z");
    let c = Catalog {
        fetched_at: fetched,
        ..Catalog::default()
    };
    assert_eq!(c.age(fetched + 3 * MINUTE), nanos(3 * MINUTE));
}

#[test]
fn parse_retains_raw_unknown_model_fields() {
    let c = parse(
        valid_envelope_json(r#""future_model_field":{"enabled":true}"#).as_bytes(),
        Source::Cache,
    )
    .unwrap();
    assert!(c.source == Source::Cache && c.etag == "etag-1" && c.backend == BACKEND_URL);
    let raw = json::split_object(c.models[0].raw.as_str())
        .unwrap()
        .unwrap();
    let field = raw.iter().find(|(k, _)| k == "future_model_field").unwrap();
    assert_eq!(field.1.as_str(), r#"{"enabled":true}"#);
    assert!(raw.iter().any(|(k, _)| k == "slug"));
}

#[test]
fn parse_accepts_imported_codex_cache_without_backend() {
    let data = valid_envelope_json("").replacen(
        r#""backend":"https://chatgpt.com/backend-api/codex","#,
        "",
        1,
    );
    let c = parse(data.as_bytes(), Source::Cache).unwrap();
    assert_eq!(c.backend, "");
}

#[test]
fn parse_rejects_invalid_and_trailing_json() {
    for (name, data) in [
        ("invalid", r#"{"models":["#.to_owned()),
        ("trailing object", valid_envelope_json("") + " {}"),
        ("trailing garbage", valid_envelope_json("") + " nope"),
    ] {
        assert!(parse(data.as_bytes(), Source::Cache).is_err(), "{name}");
    }
}

#[test]
fn parse_requires_fetched_at_outside_fallback() {
    let data = br#"{"client_version":"0.144.6","models":[{"slug":"m","default_reasoning_level":"medium","supported_reasoning_levels":[{"effort":"medium"}],"context_window":1,"max_context_window":1,"effective_context_window_percent":100,"input_modalities":["text"]}]}"#;
    for source in [Source::Live, Source::Cache] {
        let error = parse(data, source).unwrap_err();
        assert!(
            error.to_string().contains("fetched_at"),
            "{source}: {error}"
        );
    }
    parse(data, Source::Fallback).unwrap();
}

#[test]
fn parse_applies_codex_effective_context_default_when_omitted() {
    let data = br#"{"models":[{"slug":"m","default_reasoning_level":"medium","supported_reasoning_levels":[{"effort":"medium"}],"context_window":272000,"max_context_window":272000,"input_modalities":["text","image"]}]}"#;
    let got = parse(data, Source::Fallback).unwrap();
    assert_eq!(got.models[0].effective_context_window_percent, 95);
}

#[test]
fn validate_rules() {
    type Mutate = fn(&mut Catalog);
    let tests: [(&str, &str, Mutate); 17] = [
        ("models required", "models", |c| c.models.clear()),
        ("slug required", "slug", |c| c.models[0].slug.clear()),
        ("unique slugs", "duplicate", |c| {
            let first = c.models[0].clone();
            c.models.push(first);
        }),
        ("positive context", "context_window", |c| {
            c.models[0].context_window = 0
        }),
        ("max at least context", "max_context_window", |c| {
            c.models[0].max_context_window = c.models[0].context_window - 1
        }),
        (
            "effective percent lower bound",
            "effective_context_window_percent",
            |c| c.models[0].effective_context_window_percent = 0,
        ),
        (
            "effective percent upper bound",
            "effective_context_window_percent",
            |c| c.models[0].effective_context_window_percent = 101,
        ),
        (
            "reasoning efforts required",
            "supported_reasoning_levels",
            |c| c.models[0].supported_reasoning_levels.clear(),
        ),
        ("reasoning effort required", "effort", |c| {
            c.models[0].supported_reasoning_levels[0].effort.clear()
        }),
        ("unique reasoning efforts", "duplicate", |c| {
            let first = c.models[0].supported_reasoning_levels[0].clone();
            c.models[0].supported_reasoning_levels.push(first);
        }),
        ("default effort supported", "default_reasoning_level", |c| {
            c.models[0].default_reasoning_level = "high".into()
        }),
        ("unique service tier IDs", "service tier", |c| {
            let first = c.models[0].service_tiers[0].clone();
            c.models[0].service_tiers.push(first);
        }),
        ("service tier ID required", "service tier ID", |c| {
            c.models[0].service_tiers[0].id.clear()
        }),
        (
            "default service tier supported",
            "default_service_tier",
            |c| c.models[0].default_service_tier = "standard".into(),
        ),
        (
            "default service tier requires tiers",
            "default_service_tier",
            |c| c.models[0].service_tiers.clear(),
        ),
        ("modalities required", "input_modalities", |c| {
            c.models[0].input_modalities.clear()
        }),
        ("cache fetched at required", "fetched_at", |c| {
            c.fetched_at = zero_time()
        }),
    ];
    for (name, want, mutate) in tests {
        let mut c = valid_catalog();
        mutate(&mut c);
        let error = c.validate().unwrap_err().to_string();
        assert!(
            error.to_lowercase().contains(&want.to_lowercase()),
            "{name}: {error}, want {want}"
        );
    }
}

#[test]
fn validate_allows_empty_default_service_tier() {
    let mut c = valid_catalog();
    c.models[0].default_service_tier.clear();
    c.validate().unwrap();
}

#[test]
fn fresh_boundaries_and_identity() {
    let now = at("2026-07-21T12:00:00Z");
    let mut base = valid_catalog();
    base.fetched_at = now - DEFAULT_TTL;
    // One representable tick past each inclusive boundary.
    let tick = Duration::from_nanos(if cfg!(windows) { 100 } else { 1 });
    type Mutate = Option<Box<dyn Fn(&mut Catalog)>>;
    let tests: Vec<(&str, Mutate, &str, &str, bool)> = vec![
        ("age equal ttl", None, CLIENT_VERSION, BACKEND_URL, true),
        (
            "age beyond ttl",
            Some(Box::new(move |c| c.fetched_at = now - DEFAULT_TTL - tick)),
            CLIENT_VERSION,
            BACKEND_URL,
            false,
        ),
        (
            "client mismatch",
            None,
            "different-client",
            BACKEND_URL,
            false,
        ),
        (
            "backend mismatch",
            None,
            CLIENT_VERSION,
            "https://other.invalid",
            false,
        ),
        (
            "missing backend accepted only when expected missing",
            Some(Box::new(|c| c.backend.clear())),
            CLIENT_VERSION,
            "",
            true,
        ),
        (
            "missing backend rejected for codex backend",
            Some(Box::new(|c| c.backend.clear())),
            CLIENT_VERSION,
            BACKEND_URL,
            false,
        ),
        (
            "future within tolerance",
            Some(Box::new(move |c| {
                c.fetched_at = now + 30 * Duration::from_secs(1)
            })),
            CLIENT_VERSION,
            BACKEND_URL,
            true,
        ),
        (
            "future beyond tolerance",
            Some(Box::new(move |c| {
                c.fetched_at = now + Duration::from_secs(30) + tick
            })),
            CLIENT_VERSION,
            BACKEND_URL,
            false,
        ),
        (
            "zero fetched at",
            Some(Box::new(|c| c.fetched_at = zero_time())),
            CLIENT_VERSION,
            BACKEND_URL,
            false,
        ),
    ];
    for (name, mutate, client, backend, want) in tests {
        let mut c = base.clone();
        if let Some(mutate) = mutate {
            mutate(&mut c);
        }
        assert_eq!(c.fresh(now, DEFAULT_TTL, client, backend), want, "{name}");
    }
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn save_load_round_trip_and_permissions() {
    let dir = TempDir::new();
    let path = dir.join("nested").join("models.json");
    let mut c = valid_catalog();
    c.backend.clear(); // Clodex-owned cache must still identify its sole backend.
    let first = c.models[0].clone();
    c.models.push(first);
    c.models[0].slug = "z-model".into();
    c.models[1].slug = "a-model".into();
    c.models[0].raw =
        Raw::new_unchecked(r#"{"max_output_tokens":999,"base_instructions":"must not serialize"}"#);

    save(&path, &c).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(mode(&path), 0o600);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        save(&path, &c).unwrap();
        assert_eq!(mode(&path), 0o600, "overwrite mode");
    }
    let data = fs::read_to_string(&path).unwrap();
    assert!(
        !data.to_lowercase().contains("output")
            && !data.contains("base_instructions")
            && !data.contains(r#""raw""#),
        "unsafe/non-envelope field serialized: {data}"
    );

    let mut loaded = load_file(&path, Source::Cache).unwrap();
    assert!(loaded.backend == BACKEND_URL && loaded.source == Source::Cache);
    assert_eq!(
        [
            loaded.models[0].slug.as_str(),
            loaded.models[1].slug.as_str()
        ],
        ["z-model", "a-model"]
    );
    for model in c.models.iter_mut().chain(loaded.models.iter_mut()) {
        model.raw = Raw::default();
    }
    assert_eq!(loaded.models, c.models);
    assert_eq!(loaded.fetched_at, c.fetched_at);
    assert_eq!(loaded.etag, c.etag);
    assert_eq!(loaded.client_version, c.client_version);
}

#[test]
fn save_invalid_does_not_overwrite() {
    let dir = TempDir::new();
    let path = dir.join("models.json");
    fs::write(&path, "original").unwrap();
    let mut c = valid_catalog();
    c.models.clear();
    assert!(save(&path, &c).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "original");
}

#[test]
fn save_failure_cleans_temporary_file() {
    let dir = TempDir::new();
    let path = dir.join("destination");
    fs::create_dir(&path).unwrap();
    assert!(save(&path, &valid_catalog()).is_err());
    let entries: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(entries, ["destination"], "temporary files remain");
}

/// Error texts generated by the Go implementation (Go 1.26.12) for the same inputs.
#[test]
fn parse_error_texts_match_go() {
    const M: &str = r#""slug":"m","default_reasoning_level":"medium","supported_reasoning_levels":[{"effort":"medium"}],"context_window":1,"max_context_window":1,"input_modalities":["text"]"#;
    let model = |extra: &str| format!(r#"{{"models":[{{{M},{extra}}}]}}"#);
    let fetched = |at: &str| format!(r#"{{"fetched_at":{at},"models":[]}}"#);
    let cases: Vec<(String, &str)> = vec![
        ("".into(), "parse catalog JSON: EOF"),
        (" ".into(), "parse catalog JSON: EOF"),
        (
            r#"{"models":["#.into(),
            "parse catalog JSON: unexpected EOF",
        ),
        (
            r#"{"models":[]} {}"#.into(),
            "parse catalog JSON: trailing JSON value",
        ),
        (
            r#"{"models":[]} nope"#.into(),
            "parse catalog JSON: trailing data: invalid character 'o' in literal null (expecting 'u')",
        ),
        (
            r#"{"models":[]} {"#.into(),
            "parse catalog JSON: trailing data: unexpected EOF",
        ),
        (
            "[]".into(),
            "parse catalog JSON: json: cannot unmarshal array into Go value of type catalog.envelope",
        ),
        (
            "5".into(),
            "parse catalog JSON: json: cannot unmarshal number into Go value of type catalog.envelope",
        ),
        ("null".into(), "catalog models must not be empty"),
        (
            r#"{"models":5}"#.into(),
            "parse catalog JSON: json: cannot unmarshal number into Go struct field envelope.models of type []json.RawMessage",
        ),
        (
            r#"{"etag":5,"models":[]}"#.into(),
            "parse catalog JSON: json: cannot unmarshal number into Go struct field envelope.etag of type string",
        ),
        (
            fetched("5"),
            "parse catalog JSON: Time.UnmarshalJSON: input is not a JSON string",
        ),
        (
            fetched(r#""x""#),
            r#"parse catalog JSON: parsing time "x" as "2006-01-02T15:04:05Z07:00": cannot parse "x" as "2006""#,
        ),
        (
            fetched(r#""2026-13-01T00:00:00Z""#),
            r#"parse catalog JSON: parsing time "2026-13-01T00:00:00Z": month out of range"#,
        ),
        (
            fetched(r#""2026-01-01T00:00:00""#),
            r#"parse catalog JSON: parsing time "2026-01-01T00:00:00" as "2006-01-02T15:04:05Z07:00": cannot parse "" as "Z07:00""#,
        ),
        (
            fetched(r#""2026-01-01 00:00:00Z""#),
            r#"parse catalog JSON: parsing time "2026-01-01 00:00:00Z" as "2006-01-02T15:04:05Z07:00": cannot parse " 00:00:00Z" as "T""#,
        ),
        (
            fetched(r#""2026-02-30T00:00:00Z""#),
            r#"parse catalog JSON: parsing time "2026-02-30T00:00:00Z": day out of range"#,
        ),
        (
            fetched(r#""2026-01-01T1:00:00Z""#),
            "catalog models must not be empty",
        ),
        (
            fetched(r#""2026-01-01T25:00:00Z""#),
            r#"parse catalog JSON: parsing time "2026-01-01T25:00:00Z": hour out of range"#,
        ),
        (
            fetched(r#""2026-01-01T00:00:00.Z""#),
            r#"parse catalog JSON: parsing time "2026-01-01T00:00:00.Z" as "2006-01-02T15:04:05Z07:00": cannot parse ".Z" as "Z07:00""#,
        ),
        (
            fetched(r#""2026-01-01T00:00:00+0100""#),
            r#"parse catalog JSON: parsing time "2026-01-01T00:00:00+0100" as "2006-01-02T15:04:05Z07:00": cannot parse "+0100" as "Z07:00""#,
        ),
        (
            fetched(r#""2026-01-01T00:00:00Zjunk""#),
            r#"parse catalog JSON: parsing time "2026-01-01T00:00:00Zjunk": extra text: "junk""#,
        ),
        (
            fetched(r#""\u0032026-01-01T00:00:00Z""#),
            r#"parse catalog JSON: parsing time "\\u0032026-01-01T00:00:00Z" as "2006-01-02T15:04:05Z07:00": cannot parse "\\u0032026-01-01T00:00:00Z" as "2006""#,
        ),
        (
            fetched(r#""2026-01-01T00:00:00+24:00""#),
            "catalog models must not be empty",
        ),
        (
            fetched(r#""2026-01-01T00:00:60Z""#),
            r#"parse catalog JSON: parsing time "2026-01-01T00:00:60Z": second out of range"#,
        ),
        (
            fetched(r#""2026-01-01t00:00:00z""#),
            r#"parse catalog JSON: parsing time "2026-01-01t00:00:00z" as "2006-01-02T15:04:05Z07:00": cannot parse "t00:00:00z" as "T""#,
        ),
        (fetched("null"), "catalog models must not be empty"),
        (
            fetched(r#""0001-01-01T00:00:00Z""#),
            "catalog models must not be empty",
        ),
        (
            r#"{"models":[5]}"#.into(),
            "parse model 0: json: cannot unmarshal number into Go value of type catalog.modelWithoutMethods",
        ),
        (
            r#"{"models":[null]}"#.into(),
            "model 0 slug must not be empty",
        ),
        (
            model(r#""context_window":"x""#),
            "parse model 0: json: cannot unmarshal string into Go struct field modelWithoutMethods.context_window of type int",
        ),
        (
            model(r#""context_window":1.5"#),
            "parse model 0: json: cannot unmarshal number 1.5 into Go struct field modelWithoutMethods.context_window of type int",
        ),
        (
            model(r#""context_window":1e3"#),
            "parse model 0: json: cannot unmarshal number 1e3 into Go struct field modelWithoutMethods.context_window of type int",
        ),
        (
            model(r#""context_window":99999999999999999999"#),
            "parse model 0: json: cannot unmarshal number 99999999999999999999 into Go struct field modelWithoutMethods.context_window of type int",
        ),
        (
            model(r#""supported_reasoning_levels":[{"effort":5}]"#),
            "parse model 0: json: cannot unmarshal number into Go struct field ReasoningLevel.supported_reasoning_levels.effort of type string",
        ),
        (
            model(r#""supported_reasoning_levels":"x""#),
            "parse model 0: json: cannot unmarshal string into Go struct field modelWithoutMethods.supported_reasoning_levels of type []catalog.ReasoningLevel",
        ),
        (
            model(r#""input_modalities":[5]"#),
            "parse model 0: json: cannot unmarshal number into Go struct field modelWithoutMethods.input_modalities of type string",
        ),
        (
            model(r#""supports_parallel_tool_calls":"x""#),
            "parse model 0: json: cannot unmarshal string into Go struct field modelWithoutMethods.supports_parallel_tool_calls of type bool",
        ),
        (
            model(r#""service_tiers":[{"id":true}]"#),
            "parse model 0: json: cannot unmarshal bool into Go struct field ServiceTier.service_tiers.id of type string",
        ),
        (
            model(r#""auto_compact_token_limit":"x""#),
            "parse model 0: json: cannot unmarshal string into Go struct field modelWithoutMethods.auto_compact_token_limit of type int",
        ),
        (
            model(r#""slug":{}"#),
            "parse model 0: json: cannot unmarshal object into Go struct field modelWithoutMethods.slug of type string",
        ),
        (
            model(r#""context_window":"x","slug":5"#),
            "parse model 0: json: cannot unmarshal string into Go struct field modelWithoutMethods.context_window of type int",
        ),
        (
            model(r#""supported_reasoning_levels":[5]"#),
            "parse model 0: json: cannot unmarshal number into Go struct field modelWithoutMethods.supported_reasoning_levels of type catalog.ReasoningLevel",
        ),
        (
            model(r#""service_tiers":{}"#),
            "parse model 0: json: cannot unmarshal object into Go struct field modelWithoutMethods.service_tiers of type []catalog.ServiceTier",
        ),
        (
            model(r#""max_context_window":0"#),
            r#"model "m" max_context_window (0) must be at least context_window (1)"#,
        ),
        (
            model(r#""supported_reasoning_levels":[null],"default_reasoning_level":"""#),
            r#"model "m" default_reasoning_level "" is not supported"#,
        ),
        (
            model(r#""context_window":-0"#),
            r#"model "m" context_window must be positive"#,
        ),
        (
            format!(r#"{{"models":[{{{M}}}],"backend":5}}"#),
            "parse catalog JSON: json: cannot unmarshal number into Go struct field envelope.backend of type string",
        ),
    ];
    for (input, want) in cases {
        let got = parse(input.as_bytes(), Source::Fallback).unwrap_err();
        assert_eq!(got.to_string(), want, "input {input}");
    }
    for ok in [
        model(r#""SLUG":"Q","ſlug":"z""#),
        model(r#""auto_compact_token_limit":null"#),
        model(r#""priority":-1"#),
    ] {
        parse(ok.as_bytes(), Source::Fallback).unwrap();
    }
    let folded = parse(
        model(r#""SLUG":"Q","ſlug":"z""#).as_bytes(),
        Source::Fallback,
    )
    .unwrap();
    assert_eq!(folded.models[0].slug, "z");

    let live = |data: &str| {
        parse_live_catalog(data.as_bytes(), at("2026-01-01T00:00:00Z"), "")
            .unwrap_err()
            .to_string()
    };
    assert_eq!(live(""), "discover Codex models: decode response: EOF");
    assert_eq!(
        live("[]"),
        r#"discover Codex models: decode response: json: cannot unmarshal array into Go value of type struct { Models []json.RawMessage "json:\"models\"" }"#
    );
    assert_eq!(
        live(r#"{"models":5}"#),
        "discover Codex models: decode response: json: cannot unmarshal number into Go struct field .models of type []json.RawMessage"
    );
    assert_eq!(
        live(r#"{"models":[]} {"#),
        "discover Codex models: trailing response data: unexpected EOF"
    );
    assert_eq!(
        live("null"),
        "discover Codex models: response models field is required"
    );
}

#[test]
fn save_writes_go_cache_envelope() {
    const M: &str = r#""slug":"m","default_reasoning_level":"medium","supported_reasoning_levels":[{"effort":"medium"}],"context_window":1,"max_context_window":1,"input_modalities":["text"]"#;
    let data = format!(
        r#"{{"models":[{{{M},"auto_compact_token_limit":7,"display_name":"<a&b>","service_tiers":[{{"id":"p"}}],"default_service_tier":"p","additional_speed_tiers":[]}}]}}"#
    );
    let mut c = parse(data.as_bytes(), Source::Fallback).unwrap();
    c.fetched_at = at("2026-07-21T12:00:00.000000123Z");
    c.backend.clear();
    let dir = TempDir::new();
    let path = dir.join("x.json");
    save(&path, &c).unwrap();
    let want = r#"{
  "fetched_at": "2026-07-21T12:00:00.000000123Z",
  "client_version": "",
  "backend": "https://chatgpt.com/backend-api/codex",
  "models": [
    {
      "slug": "m",
      "display_name": "\u003ca\u0026b\u003e",
      "default_reasoning_level": "medium",
      "supported_reasoning_levels": [
        {
          "effort": "medium"
        }
      ],
      "context_window": 1,
      "max_context_window": 1,
      "auto_compact_token_limit": 7,
      "effective_context_window_percent": 95,
      "service_tiers": [
        {
          "id": "p"
        }
      ],
      "default_service_tier": "p",
      "supports_parallel_tool_calls": false,
      "supports_image_detail_original": false,
      "input_modalities": [
        "text"
      ],
      "use_responses_lite": false
    }
  ]
}
"#;
    // Windows SystemTime (like Go walltime) counts 100 ns ticks.
    #[cfg(windows)]
    let want = want.replace(".000000123Z", ".0000001Z");
    assert_eq!(fs::read_to_string(&path).unwrap(), want);
    assert_eq!(
        load_file("/nonexistent/x.json", Source::Cache)
            .unwrap_err()
            .to_string(),
        if cfg!(windows) {
            r#"read catalog "/nonexistent/x.json": open /nonexistent/x.json: The system cannot find the path specified."#
        } else {
            r#"read catalog "/nonexistent/x.json": open /nonexistent/x.json: no such file or directory"#
        }
    );
    assert_eq!(
        save(dir.join("a/b"), &Catalog::default())
            .unwrap_err()
            .to_string(),
        "save catalog: catalog fetched_at is required outside fallback"
    );
}

pub(super) fn valid_catalog() -> Catalog {
    Catalog {
        models: vec![Model {
            slug: "model-a".into(),
            display_name: "Model A".into(),
            description: "Test model.".into(),
            default_reasoning_level: "medium".into(),
            supported_reasoning_levels: vec![ReasoningLevel {
                effort: "medium".into(),
                description: "Balanced".into(),
            }],
            context_window: 100,
            max_context_window: 200,
            effective_context_window_percent: 95,
            additional_speed_tiers: vec!["fast".into()],
            service_tiers: vec![ServiceTier {
                id: "priority".into(),
                name: "Fast".into(),
                description: String::new(),
            }],
            default_service_tier: "priority".into(),
            supports_parallel_tool_calls: true,
            supports_image_detail_original: true,
            input_modalities: vec!["text".into(), "image".into()],
            visibility: "list".into(),
            priority: 1,
            ..Model::default()
        }],
        fetched_at: at("2026-07-21T12:00:00.000000123Z"),
        etag: "etag-1".into(),
        client_version: CLIENT_VERSION.into(),
        backend: BACKEND_URL.into(),
        cache_scope: String::new(),
        source: Source::Cache,
    }
}

fn valid_envelope_json(extra_model_field: &str) -> String {
    let comma = if extra_model_field.is_empty() {
        String::new()
    } else {
        format!(",{extra_model_field}")
    };
    format!(
        r#"{{
		"fetched_at":"2026-07-21T12:00:00Z",
		"etag":"etag-1",
		"client_version":"0.144.6",
		"backend":"https://chatgpt.com/backend-api/codex",
		"future_envelope_field":true,
		"models":[{{
			"slug":"model-a",
			"display_name":"Model A",
			"description":"Test model.",
			"default_reasoning_level":"medium",
			"supported_reasoning_levels":[{{"effort":"medium","description":"Balanced"}}],
			"context_window":100,
			"max_context_window":200,
			"effective_context_window_percent":95,
			"service_tiers":[{{"id":"priority","name":"Fast"}}],
			"input_modalities":["text"]{comma}
		}}]
	}}"#
    )
}

// ---- discovery ----

fn clock(now: SystemTime) -> oauth::Clock {
    Arc::new(move || now)
}

fn unix(t: SystemTime) -> i64 {
    crate::util::unix_parts(t).0
}

/// Go `discoveryAuth`: a coordinator over a fresh auth.json in its own directory.
struct Auth {
    _dir: TempDir,
    coordinator: Coordinator,
    access: String,
}

fn discovery_auth(now: SystemTime, account_id: &str, oauth: Option<oauth::Client>) -> Auth {
    let access = synthetic_jwt(obj([
        ("exp", unix(now + HOUR).into()),
        ("generation", "old".into()),
    ]));
    let id = synthetic_jwt(obj([
        ("exp", unix(now + HOUR).into()),
        (
            "https://api.openai.com/auth",
            obj([("chatgpt_account_id", account_id.into())]),
        ),
    ]));
    let dir = TempDir::new();
    let store = Store::new(dir.join("auth.json"));
    store
        .save_login(
            &TokenSet {
                id_token: id,
                access_token: access.clone(),
                refresh_token: "refresh-secret".into(),
                account_id: account_id.into(),
                expires_in: 0,
            },
            now,
        )
        .unwrap();
    Auth {
        _dir: dir,
        coordinator: Coordinator {
            store: Arc::new(store),
            oauth,
            now: Some(clock(now)),
        },
        access,
    }
}

fn live_models_json(slug: &str) -> String {
    format!(
        r#"{{"models":[{{
		"slug":{},"display_name":"Live","description":"Live model.",
		"default_reasoning_level":"medium",
		"supported_reasoning_levels":[{{"effort":"low"}},{{"effort":"medium"}}],
		"context_window":272000,"max_context_window":272000,
		"effective_context_window_percent":95,
		"service_tiers":[{{"id":"priority","name":"Fast"}}],
		"default_service_tier":"priority","additional_speed_tiers":["fast"],
		"supports_parallel_tool_calls":true,"supports_image_detail_original":true,
		"input_modalities":["text","image"],"use_responses_lite":false
	}}]}}"#,
        quote(slug)
    )
}

fn reply(writer: &mut ResponseWriter, status: u16, body: &str) {
    if status != 0 {
        writer.write_header(status);
    }
    let _ = writer.write_all(body.as_bytes());
}

fn client(coordinator: &Coordinator, server: &TestServer, now: SystemTime) -> DiscoveryClient {
    DiscoveryClient {
        http_client: None,
        auth: Some(coordinator.clone()),
        endpoint: format!("{}/models", server.url()),
        now: Some(clock(now)),
    }
}

#[test]
fn discovery_fetch_uses_exact_endpoint_headers_and_live_envelope() {
    let now = at("2026-07-21T18:00:00.000000123Z");
    let auth = discovery_auth(now, "account-test", None);
    let seen = Arc::new(Mutex::new(None));
    let record = Arc::clone(&seen);
    let server = TestServer::new(move |r: &mut ServerRequest, w: &mut ResponseWriter| {
        *record.lock().unwrap() = Some((
            r.method.clone(),
            r.url.path.clone(),
            r.url.raw_query.clone(),
            r.headers.clone(),
        ));
        w.headers().set("ETag", r#"W/"models-7""#);
        w.headers().set("Content-Type", "application/json");
        reply(w, 0, &live_models_json("live-model"));
    });
    let client = DiscoveryClient {
        endpoint: format!("{}/backend-api/codex/models", server.url()),
        ..client(&auth.coordinator, &server, now)
    };
    let got = client.fetch(&Cancel::new()).unwrap();
    let (method, path, query, headers) = seen.lock().unwrap().take().unwrap();
    assert_eq!(
        (method.as_str(), path.as_str(), query.as_str()),
        ("GET", "/backend-api/codex/models", "client_version=0.177.3")
    );
    for (name, want) in [
        ("Authorization", format!("Bearer {}", auth.access)),
        ("ChatGPT-Account-ID", "account-test".into()),
        ("originator", "codex_cli_rs".into()),
        ("version", CLIENT_VERSION.into()),
    ] {
        assert_eq!(headers.get_str(name), want, "header {name}");
    }
    let user_agent = headers.get_str("User-Agent");
    assert!(
        user_agent.contains(&format!("codex_cli_rs/{CLIENT_VERSION}"))
            && user_agent.contains(&format!("{} {}", go_os(), go_arch()))
            && user_agent.contains("clodex/0.1.0"),
        "User-Agent = {user_agent}"
    );
    assert!(
        got.source == Source::Live
            && got.fetched_at == now
            && got.etag == r#"W/"models-7""#
            && got.client_version == CLIENT_VERSION
            && got.backend == BACKEND_URL
    );
    assert_eq!(got.models.len(), 1);
    assert_eq!(got.models[0].slug, "live-model");
    assert!(!got.models[0].raw.is_empty());
}

#[test]
fn discovery_fetch_rejects_invalid_endpoints_and_responses() {
    let now = at("2026-07-21T18:00:00Z");
    let auth = discovery_auth(now, "account-test", None);
    for endpoint in [
        "http://chatgpt.com/backend-api/codex/models",
        "https://example.com/backend-api/codex/models",
        "https://chatgpt.com:444/backend-api/codex/models",
        "https://chatgpt.com/backend-api/codex/responses",
        "https://chatgpt.com/backend-api/codex/models?other=1",
        "ftp://127.0.0.1/models",
    ] {
        let client = DiscoveryClient {
            auth: Some(auth.coordinator.clone()),
            endpoint: endpoint.into(),
            now: Some(clock(now)),
            ..DiscoveryClient::default()
        };
        assert!(client.endpoint_url().is_err(), "{endpoint}");
    }
    let trailing = live_models_json("m") + "{}";
    for (name, status, body, want_status, want) in [
        (
            "upstream status",
            503,
            r#"{"detail":"catalog unavailable"}"#,
            503,
            "catalog unavailable",
        ),
        ("malformed JSON", 200, r#"{"models":["#, 0, "decode"),
        ("missing models", 200, "{}", 0, "models"),
        (
            "invalid model",
            200,
            r#"{"models":[{"slug":"bad"}]}"#,
            0,
            "context_window",
        ),
        ("trailing JSON", 200, trailing.as_str(), 0, "trailing"),
    ] {
        let body = body.to_owned();
        let server = TestServer::new(move |_: &mut ServerRequest, w: &mut ResponseWriter| {
            reply(w, status, &body);
        });
        let error = client(&auth.coordinator, &server, now)
            .fetch(&Cancel::new())
            .unwrap_err();
        assert!(
            error.to_string().to_lowercase().contains(want),
            "{name}: {error}"
        );
        if want_status != 0 {
            assert_eq!(
                error.http_error().unwrap().status_code,
                want_status,
                "{name}"
            );
        }
    }
}

#[test]
fn discovery_fetch_redacts_secrets_from_http_error() {
    let now = at("2026-07-21T18:00:00Z");
    let auth = discovery_auth(now, "account-secret", None);
    let body = format!(
        r#"{{"error":{{"message":"Bearer {} account_id=account-secret"}}}}"#,
        auth.access
    );
    let server = TestServer::new(move |_: &mut ServerRequest, w: &mut ResponseWriter| {
        reply(w, 503, &body);
    });
    let message = client(&auth.coordinator, &server, now)
        .fetch(&Cancel::new())
        .unwrap_err()
        .to_string();
    for secret in [auth.access.as_str(), "account-secret"] {
        assert!(!message.contains(secret), "leaked {secret}: {message}");
    }
    assert!(message.contains("<redacted>"), "{message}");
}

#[test]
fn discovery_error_message_prefers_detail_message_then_error() {
    assert_eq!(
        discovery_error_message(br#"{"detail":"d","message":"m"}"#),
        "d"
    );
    assert_eq!(
        discovery_error_message(br#"{"Message":"m","error":"e"}"#),
        "m"
    );
    assert_eq!(discovery_error_message(br#"{"error":"e"}"#), "e");
    assert_eq!(
        discovery_error_message(br#"{"error":{"message":"x"}}"#),
        "x"
    );
    // A type mismatch makes Go fall back to the whole body.
    assert_eq!(
        discovery_error_message(br#" {"detail":5,"message":"m"} "#),
        r#"{"detail":5,"message":"m"}"#
    );
    assert_eq!(discovery_error_message(b"  plain text \n"), "plain text");
}

#[test]
fn discovery_fetch_forces_exactly_one_refresh_on_401() {
    let now = at("2026-07-21T18:00:00Z");
    let new_access = synthetic_jwt(obj([
        ("exp", unix(now + HOUR).into()),
        ("generation", "new".into()),
    ]));
    let authority_calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&authority_calls);
    let granted = new_access.clone();
    let authority = TestServer::new(move |r: &mut ServerRequest, w: &mut ResponseWriter| {
        counter.fetch_add(1, Ordering::SeqCst);
        assert_eq!(r.url.path, "/oauth/token");
        w.headers().set("Content-Type", "application/json");
        reply(
            w,
            0,
            &json::to_string(&obj([("access_token", granted.as_str().into())])),
        );
    });
    let auth = discovery_auth(
        now,
        "account-test",
        Some(oauth::Client {
            issuer: authority.url(),
            ..oauth::Client::default()
        }),
    );
    let attempts = Arc::new(AtomicUsize::new(0));
    let tokens = Arc::new(Mutex::new(Vec::new()));
    let (attempt_counter, seen) = (Arc::clone(&attempts), Arc::clone(&tokens));
    let server = TestServer::new(move |r: &mut ServerRequest, w: &mut ResponseWriter| {
        let attempt = attempt_counter.fetch_add(1, Ordering::SeqCst) + 1;
        let bearer = r
            .headers
            .get_str("Authorization")
            .trim_start_matches("Bearer ");
        seen.lock().unwrap().push(bearer.to_owned());
        if attempt <= 2 {
            reply(w, 401, r#"{"detail":"expired"}"#);
            return;
        }
        reply(w, 0, &live_models_json("unreachable"));
    });
    let error = client(&auth.coordinator, &server, now)
        .fetch(&Cancel::new())
        .unwrap_err();
    assert_eq!(
        error.http_error().map(|e| e.status_code),
        Some(401),
        "{error}"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(authority_calls.load(Ordering::SeqCst), 1);
    assert_eq!(*tokens.lock().unwrap(), [auth.access.clone(), new_access]);
}

/// Go `liveManager`.
struct Live {
    manager: Arc<Manager>,
    calls: Arc<AtomicUsize>,
    _server: TestServer,
    _auth: Auth,
}

fn live_manager(now: SystemTime, cache_path: &Path, status: u16, body: &str) -> Live {
    let auth = discovery_auth(now, "account-test", None);
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let body = body.to_owned();
    let server = TestServer::new(move |_: &mut ServerRequest, w: &mut ResponseWriter| {
        counter.fetch_add(1, Ordering::SeqCst);
        reply(w, status, &body);
    });
    let manager = Manager::new(cache_path, Some(client(&auth.coordinator, &server, now)))
        .with_now(clock(now));
    Live {
        manager: Arc::new(manager),
        calls,
        _server: server,
        _auth: auth,
    }
}

impl Live {
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[test]
fn manager_resolution_order_and_honest_telemetry() {
    let now = at("2026-07-21T18:00:00Z");
    let offline = r#"{"detail":"offline"}"#;

    // fresh scoped cache wins without network
    {
        let dir = TempDir::new();
        let path = dir.join("models.json");
        let live = live_manager(now, &path, 503, offline);
        let mut cached = valid_catalog();
        cached.cache_scope = live.manager.cache_scope();
        cached.fetched_at = now - MINUTE;
        cached.models[0].slug = "fresh-cache".into();
        save(&path, &cached).unwrap();
        let got = live.manager.resolve(&Cancel::new()).unwrap();
        assert!(
            got.source == Source::Cache
                && got.age == nanos(MINUTE)
                && got.catalog.models[0].slug == "fresh-cache"
                && live.calls() == 0
                && got.live_error.is_none()
                && got.cache_error.is_none(),
            "{got:?}"
        );
        // A second Clodex process can refresh the shared file during our TTL.
        cached.models[0].slug = "new-catalog".into();
        save(&path, &cached).unwrap();
        let updated = live.manager.resolve(&Cancel::new()).unwrap();
        assert!(
            updated.source == Source::Cache
                && updated.catalog.models[0].slug == "new-catalog"
                && live.calls() == 0
        );
    }

    // live success wins and atomically refreshes cache
    {
        let dir = TempDir::new();
        let path = dir.join("nested").join("models.json");
        let live = live_manager(now, &path, 200, &live_models_json("remote"));
        let got = live.manager.resolve(&Cancel::new()).unwrap();
        assert!(
            got.source == Source::Live
                && got.catalog.models[0].slug == "remote"
                && got.age == 0
                && got.live_error.is_none()
                && got.cache_error.is_none(),
            "{got:?}"
        );
        assert_eq!(live.calls(), 1);
        let cached = load_file(&path, Source::Cache).unwrap();
        assert!(cached.models[0].slug == "remote" && cached.fetched_at == now);
        #[cfg(unix)]
        assert_eq!(mode(&path), 0o600);
    }

    // live failure uses a valid scoped stale cache and reports failure
    {
        let dir = TempDir::new();
        let path = dir.join("models.json");
        let live = live_manager(now, &path, 503, offline);
        let mut cached = valid_catalog();
        cached.cache_scope = live.manager.cache_scope();
        cached.fetched_at = now - HOUR;
        cached.models[0].slug = "stale-cache".into();
        save(&path, &cached).unwrap();
        let got = live.manager.resolve(&Cancel::new()).unwrap();
        assert!(
            got.source == Source::Cache
                && got.age == nanos(HOUR)
                && got.catalog.models[0].slug == "stale-cache"
                && got.cache_error.is_none(),
            "{got:?}"
        );
        assert_eq!(live.calls(), 1);
        assert!(got.live_error.unwrap().to_string().contains("offline"));
    }

    // invalid cache plus invalid live uses fallback and reports both
    {
        let dir = TempDir::new();
        let path = dir.join("models.json");
        fs::write(&path, r#"{"models":["#).unwrap();
        let live = live_manager(now, &path, 200, r#"{"models":[{"slug":"invalid"}]}"#);
        let got = live.manager.resolve(&Cancel::new()).unwrap();
        assert!(
            got.source == Source::Fallback
                && got.catalog.models.len() == 13
                && got.cache_error.is_some()
                && got.live_error.is_some(),
            "{got:?}"
        );
    }

    // older client version with matching scope is used when live fails
    {
        let dir = TempDir::new();
        let path = dir.join("models.json");
        let live = live_manager(now, &path, 503, offline);
        let mut cached = valid_catalog();
        cached.cache_scope = live.manager.cache_scope();
        cached.client_version = "0.150.0".into();
        cached.fetched_at = now - HOUR;
        cached.models[0].slug = "stale-mismatch".into();
        save(&path, &cached).unwrap();
        let got = live.manager.resolve(&Cancel::new()).unwrap();
        assert!(
            got.source == Source::Cache
                && got.age == nanos(HOUR)
                && got.catalog.models[0].slug == "stale-mismatch"
                && got.cache_error.is_none(),
            "{got:?}"
        );
        assert_eq!(live.calls(), 1);
        assert!(got.live_error.unwrap().to_string().contains("offline"));
    }

    // imported Codex CLI cache is ignored when live fails
    {
        let dir = TempDir::new();
        let path = dir.join("models.json");
        let imported = r#"{
			"fetched_at":"2026-07-21T17:00:00Z",
			"etag":"etag-cli",
			"client_version":"0.150.0",
			"models":[{
				"slug":"codex-150-cache",
				"display_name":"Codex CLI Cache",
				"description":"Imported Codex CLI models cache.",
				"default_reasoning_level":"medium",
				"supported_reasoning_levels":[{"effort":"medium"}],
				"context_window":100,
				"max_context_window":200,
				"effective_context_window_percent":95,
				"input_modalities":["text"]
			}]
		}"#;
        fs::write(&path, imported).unwrap();
        let live = live_manager(now, &path, 503, offline);
        let got = live.manager.resolve(&Cancel::new()).unwrap();
        assert!(
            got.source == Source::Fallback && got.live_error.is_some() && got.cache_error.is_none(),
            "{got:?}"
        );
        assert_eq!(live.calls(), 1);
    }

    // cache write failure does not hide valid live catalog
    {
        let dir = TempDir::new();
        let path = dir.join("destination");
        fs::create_dir(&path).unwrap();
        let live = live_manager(now, &path, 200, &live_models_json("remote"));
        let got = live.manager.resolve(&Cancel::new()).unwrap();
        assert!(
            got.source == Source::Live
                && got.catalog.models[0].slug == "remote"
                && got.cache_error.is_some(),
            "{got:?}"
        );
    }
}

#[test]
fn manager_concurrent_callers_coalesce_refresh_and_return_detached_catalogs() {
    let now = at("2026-07-21T18:00:00Z");
    let dir = TempDir::new();
    let auth = discovery_auth(now, "account-test", None);
    let (entered, release) = (Cancel::new(), Cancel::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let (e, r, counter) = (entered.clone(), release.clone(), Arc::clone(&calls));
    let server = TestServer::new(move |_: &mut ServerRequest, w: &mut ResponseWriter| {
        if counter.fetch_add(1, Ordering::SeqCst) == 0 {
            e.cancel();
        }
        r.wait();
        reply(w, 0, &live_models_json("coalesced"));
    });
    let manager = Arc::new(
        Manager::new(
            dir.join("models.json"),
            Some(client(&auth.coordinator, &server, now)),
        )
        .with_now(clock(now)),
    );
    const CALLERS: usize = 32;
    let barrier = Arc::new(std::sync::Barrier::new(CALLERS));
    let (sender, results) = mpsc::channel();
    let threads: Vec<_> = (0..CALLERS)
        .map(|_| {
            let (manager, barrier, sender) =
                (Arc::clone(&manager), Arc::clone(&barrier), sender.clone());
            thread::spawn(move || {
                barrier.wait();
                sender.send(manager.resolve(&Cancel::new())).unwrap();
            })
        })
        .collect();
    drop(sender);
    entered.wait();
    thread::sleep(Duration::from_millis(25));
    release.cancel();
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let mut all: Vec<Resolution> = results.into_iter().map(Result::unwrap).collect();
    for result in &all {
        assert!(
            result.source == Source::Live
                && result.catalog.models[0].slug == "coalesced"
                && result.live_error.is_none()
                && result.cache_error.is_none(),
            "{result:?}"
        );
    }
    all[0].catalog.models[0].slug = "caller-mutation".into();
    assert_eq!(all[1].catalog.models[0].slug, "coalesced");
}

#[test]
fn manager_canceled_waiter_leaves_shared_refresh_running() {
    let now = at("2026-07-21T18:00:00Z");
    let dir = TempDir::new();
    let auth = discovery_auth(now, "account-test", None);
    let (entered, release) = (Cancel::new(), Cancel::new());
    let (e, r) = (entered.clone(), release.clone());
    let server = TestServer::new(move |_: &mut ServerRequest, w: &mut ResponseWriter| {
        e.cancel();
        r.wait();
        reply(w, 0, &live_models_json("ok"));
    });
    let manager = Arc::new(
        Manager::new(
            dir.join("models.json"),
            Some(client(&auth.coordinator, &server, now)),
        )
        .with_now(clock(now)),
    );
    let leader_manager = Arc::clone(&manager);
    let leader = thread::spawn(move || leader_manager.resolve(&Cancel::new()));
    entered.wait();
    let cancel = Cancel::new();
    let (waiter_manager, waiter_cancel) = (Arc::clone(&manager), cancel.clone());
    let waiter = thread::spawn(move || waiter_manager.resolve(&waiter_cancel));
    cancel.cancel();
    assert!(waiter.join().unwrap().unwrap_err().is_canceled());
    release.cancel();
    leader.join().unwrap().unwrap();
}

#[test]
fn manager_live_waiter_retries_canceled_leader() {
    for stale in [false, true] {
        let now = at("2026-07-21T18:00:00Z");
        let auth = discovery_auth(now, "fixture-workspace", None);
        let dir = TempDir::new();
        let path = dir.join("models.json");
        if stale {
            let mut cached = parse_live_catalog(
                live_models_json("stale").as_bytes(),
                now - 2 * DEFAULT_TTL,
                "",
            )
            .unwrap();
            cached.cache_scope = auth.coordinator.store.catalog_scope();
            save(&path, &cached).unwrap();
        }
        let entered = Cancel::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let (e, counter) = (entered.clone(), Arc::clone(&calls));
        let backend = TestServer::new(move |r: &mut ServerRequest, w: &mut ResponseWriter| {
            if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                e.cancel();
                r.cancel().wait();
                return;
            }
            reply(w, 0, &live_models_json("fresh"));
        });
        let manager = Arc::new(
            Manager::new(&path, Some(client(&auth.coordinator, &backend, now)))
                .with_now(clock(now)),
        );
        let leader_cancel = Cancel::new();
        let (leader_manager, lc) = (Arc::clone(&manager), leader_cancel.clone());
        let leader = thread::spawn(move || leader_manager.resolve(&lc));
        entered.wait();
        let waiter_manager = Arc::clone(&manager);
        let waiter = thread::spawn(move || waiter_manager.resolve(&Cancel::new()));
        crate::testutil::wait_until("the waiter joins the refresh", || {
            manager.flight_waiters() == 1
        });
        leader_cancel.cancel();
        let result = waiter.join().unwrap().unwrap();
        let leader_error = leader.join().unwrap().unwrap_err();
        assert!(leader_error.is_canceled(), "stale={stale}: {leader_error}");
        assert_eq!(result.source, Source::Live, "stale={stale}");
        assert_eq!(calls.load(Ordering::SeqCst), 2, "stale={stale}");
        assert_eq!(
            result.catalog.models[0].slug, "fresh",
            "waiter received an old catalog"
        );
    }
}

#[test]
fn discovery_does_not_follow_redirects() {
    let now = at("2026-07-21T18:00:00.000000123Z");
    let auth = discovery_auth(now, "account-test", None);
    for status in [307, 308] {
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        let dest = TestServer::new(move |_: &mut ServerRequest, w: &mut ResponseWriter| {
            counter.fetch_add(1, Ordering::SeqCst);
            reply(w, 0, &live_models_json("hijacked"));
        });
        let location = format!("{}/models", dest.url());
        let src = TestServer::new(move |r: &mut ServerRequest, w: &mut ResponseWriter| {
            w.redirect(r, &location, status);
        });
        let error = client(&auth.coordinator, &src, now)
            .fetch(&Cancel::new())
            .unwrap_err();
        assert_eq!(
            error.http_error().map(|e| e.status_code),
            Some(status),
            "{error}"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "Authorization must not follow redirects"
        );
    }
}

#[test]
fn manager_scopes_catalog_to_account_across_credential_rotation() {
    for claims_in_access in [true, false] {
        check_scope_across_credential_rotation(claims_in_access);
    }
}

fn check_scope_across_credential_rotation(claims_in_access: bool) {
    let now = at("2026-07-21T18:00:00Z");
    let dir = TempDir::new();
    let path = dir.join("models.json");
    let live = live_manager(now, &path, 200, &live_models_json("remote"));
    let store = Arc::clone(
        &live
            .manager
            .discovery
            .as_ref()
            .unwrap()
            .auth
            .as_ref()
            .unwrap()
            .store,
    );
    let write_credentials = |account: &str, user: &str, plan: &str, generation: &str| {
        let token = synthetic_jwt(obj([
            ("chatgpt_account_id", account.into()),
            ("chatgpt_user_id", user.into()),
            ("chatgpt_plan_type", plan.into()),
            ("exp", unix(now + HOUR).into()),
            ("generation", generation.into()),
        ]));
        let access = if claims_in_access {
            token.clone()
        } else {
            synthetic_jwt(obj([
                ("exp", unix(now + HOUR).into()),
                ("generation", generation.into()),
            ]))
        };
        store
            .save_login(
                &TokenSet {
                    id_token: token,
                    access_token: access,
                    refresh_token: format!("synthetic-refresh-{generation}"),
                    account_id: account.into(),
                    expires_in: 0,
                },
                now,
            )
            .unwrap();
    };
    let check = |source: Source, want_calls: usize| {
        let got = live.manager.resolve(&Cancel::new()).unwrap();
        assert!(
            got.source == source && live.calls() == want_calls,
            "source={} want={source} calls={} want={want_calls}",
            got.source,
            live.calls()
        );
        got
    };

    write_credentials("workspace-first", "member-first", "plus", "old");
    let first = check(Source::Live, 1).catalog.cache_scope;
    assert!(!first.is_empty(), "saved catalog lacks cache scope");
    let on_disk = fs::read_to_string(&path).unwrap();
    for private in [
        "workspace-first",
        "member-first",
        "plus",
        "synthetic-refresh-old",
        "eyJ",
    ] {
        assert!(!on_disk.contains(private), "cache contains {private}");
    }
    write_credentials("workspace-first", "member-first", "plus", "rotated");
    assert_eq!(check(Source::Cache, 1).catalog.cache_scope, first);
    write_credentials("workspace-first", "member-second", "plus", "new-user");
    assert_ne!(check(Source::Live, 2).catalog.cache_scope, first);
    write_credentials("workspace-second", "member-second", "plus", "new-workspace");
    let second = check(Source::Live, 3).catalog.cache_scope;
    write_credentials("workspace-second", "member-second", "pro", "new-plan");
    assert_ne!(check(Source::Live, 4).catalog.cache_scope, second);

    fs::remove_file(&store.path).unwrap();
    check(Source::Fallback, 4);
}

#[test]
fn manager_rejects_catalog_when_account_changes_during_discovery() {
    let now = at("2026-07-21T18:00:00Z");
    let old = discovery_auth(now, "account-first", None);
    let fresh = discovery_auth(now, "account-second", None);
    let (entered, release) = (Cancel::new(), Cancel::new());
    let (e, r) = (entered.clone(), release.clone());
    let backend = TestServer::new(move |req: &mut ServerRequest, w: &mut ResponseWriter| {
        let account = req.headers.get_str("ChatGPT-Account-ID").to_owned();
        if account == "account-first" {
            e.cancel();
            r.wait();
        }
        reply(w, 0, &live_models_json(&format!("model-{account}")));
    });
    struct Release(Cancel);
    impl Drop for Release {
        fn drop(&mut self) {
            self.0.cancel();
        }
    }
    let _release = Release(release.clone());
    let dir = TempDir::new();
    let manager = Arc::new(
        Manager::new(
            dir.join("models.json"),
            Some(client(&old.coordinator, &backend, now)),
        )
        .with_now(clock(now)),
    );
    let leader_manager = Arc::clone(&manager);
    let leader = thread::spawn(move || leader_manager.resolve(&Cancel::new()).unwrap());
    entered.wait();
    let replacement = fresh.coordinator.store.read().unwrap();
    old.coordinator
        .store
        .update_atomically(|file| {
            file.tokens = replacement.tokens.clone();
            Ok(())
        })
        .unwrap();
    let after_switch = manager.resolve(&Cancel::new()).unwrap();
    assert!(
        after_switch.source == Source::Live
            && after_switch.catalog.models[0].slug == "model-account-second",
        "current account coalesced with previous account: {after_switch:?}"
    );
    release.cancel();
    let previous = leader.join().unwrap();
    assert!(
        previous.source == Source::Fallback && previous.live_error.is_some(),
        "previous account served stale catalog: {previous:?}"
    );
    let after = manager.resolve(&Cancel::new()).unwrap();
    assert!(
        after.source == Source::Cache && after.catalog.models[0].slug == "model-account-second",
        "previous account changed current cache: {after:?}"
    );
}

#[test]
fn resolve_offline_never_discovers() {
    let now = SystemTime::now();
    let dir = TempDir::new();
    let path = dir.join("models.json");
    let live = live_manager(now, &path, 200, &live_models_json("network"));
    let mut cached = valid_catalog();
    cached.fetched_at = now - 24 * HOUR;
    cached.models[0].slug = "offline-only".into();
    let current = live.manager.cache_scope();
    for scope in ["", current.as_str(), "different-workspace"] {
        if !scope.is_empty() {
            cached.cache_scope = scope.into();
            save(&path, &cached).unwrap();
        }
        let got = live.manager.resolve_offline(&Cancel::new()).unwrap();
        if scope == current {
            assert!(
                got.source == Source::Cache && got.catalog.models[0].slug == "offline-only",
                "expected scoped stale model"
            );
        } else {
            assert_eq!(got.source, Source::Fallback, "expected embedded models");
        }
    }
    assert_eq!(
        live.calls(),
        0,
        "offline resolution made a discovery request"
    );
}

/// Go `TestLiveModelDiscovery`: queries the real backend with the real Codex login.
#[test]
#[ignore = "set CLODEX_LIVE_TESTS=1 and run with --ignored to query the live Codex catalog"]
fn live_model_discovery() {
    if std::env::var_os("CLODEX_LIVE_TESTS").is_none_or(|v| v.is_empty()) {
        return;
    }
    let home = std::env::var_os("HOME").expect("HOME");
    let path = crate::auth::resolve_codex_auth_path(home).unwrap();
    let coordinator = Coordinator {
        store: Arc::new(Store::new(path)),
        oauth: Some(oauth::Client::default()),
        now: None,
    };
    let got = DiscoveryClient {
        auth: Some(coordinator),
        ..DiscoveryClient::default()
    }
    .fetch(&Cancel::new())
    .unwrap();
    assert!(got.source == Source::Live && !got.models.is_empty());
    eprintln!(
        "live catalog source={} models={} first={}",
        got.source,
        got.models.len(),
        got.models[0].slug
    );
}
