use super::*;
use crate::catalog::{ReasoningLevel, ServiceTier, load_fallback};

fn fallback_catalog() -> Catalog {
    load_fallback().unwrap()
}

fn levels(efforts: &[&str]) -> Vec<ReasoningLevel> {
    efforts
        .iter()
        .map(|effort| ReasoningLevel {
            effort: (*effort).into(),
            description: String::new(),
        })
        .collect()
}

fn model(slug: &str, default_effort: &str, efforts: &[&str]) -> Model {
    Model {
        slug: slug.into(),
        default_reasoning_level: default_effort.into(),
        supported_reasoning_levels: levels(efforts),
        ..Model::default()
    }
}

fn priority_tier() -> ServiceTier {
    ServiceTier {
        id: "priority".into(),
        ..ServiceTier::default()
    }
}

fn catalog_of(models: Vec<Model>) -> Catalog {
    Catalog {
        models,
        ..Catalog::default()
    }
}

#[test]
fn resolve_accepts_model_id_grammar() {
    let cat = fallback_catalog();
    for (request, effort, fast, service_tier) in [
        ("gpt-5.6-sol", "medium", false, ""),
        ("gpt-5.6-sol:high", "high", false, ""),
        ("gpt-5.6-sol:fast", "medium", true, "priority"),
        ("gpt-5.6-sol:xhigh:fast", "xhigh", true, "priority"),
    ] {
        let got = resolve(&cat, request, "gpt-5.6-sol:medium", 0).unwrap();
        assert!(
            got.model.slug == "gpt-5.6-sol"
                && got.effort == effort
                && got.fast == fast
                && got.service_tier == service_tier,
            "{request}: {got:?}"
        );
    }
}

#[test]
fn claude_carrier_round_trips_canonical_selection() {
    let cat = fallback_catalog();
    let canonical = "gpt-5.6-sol:high:fast";
    let carrier = claude_carrier_id(canonical);
    assert_eq!(carrier, "anthropic-clodex-gpt-5.6-sol:high:fast[1m]");
    assert_eq!(
        canonical_id_from_claude_carrier(&carrier).as_deref(),
        Some(canonical)
    );
    let got = resolve(&cat, &carrier, "gpt-5.6-luna:low", 0).unwrap();
    assert!(
        got.canonical_id() == canonical
            && got.model.slug == "gpt-5.6-sol"
            && got.effort == "high"
            && got.fast,
        "{got:?}"
    );
}

#[test]
fn malformed_carrier_remains_unknown_fallback() {
    let cat = fallback_catalog();
    for request in [
        "anthropic-clodex-gpt-5.6-sol[wrong]",
        "anthropic-clodex-[1m]",
        "anthropic-clodex-future[1m]",
    ] {
        assert!(
            resolve(&cat, request, "gpt-5.6-luna:low", 0).is_err(),
            "{request}"
        );
    }
}

#[test]
fn resolve_accepts_stripped_claude_carrier_and_plain_context_suffix() {
    let cat = fallback_catalog();
    for (request, want) in [
        ("anthropic-clodex-gpt-5.6-sol", "gpt-5.6-sol:medium"),
        ("anthropic-clodex-gpt-5.6-sol:low", "gpt-5.6-sol:low"),
        (
            "anthropic-clodex-gpt-5.6-sol:high:fast",
            "gpt-5.6-sol:high:fast",
        ),
        ("gpt-5.6-sol:low[1m]", "gpt-5.6-sol:low"),
        ("gpt-5.6-sol:high:fast[1m]", "gpt-5.6-sol:high:fast"),
        ("gpt-5.6-sol[1m]", "gpt-5.6-sol:medium"),
    ] {
        let got = resolve(&cat, request, "gpt-5.6-luna:low", 0).unwrap();
        assert_eq!(got.canonical_id(), want, "{request}");
    }
}

#[test]
fn resolve_unwraps_carrier_default_id() {
    let cat = fallback_catalog();
    let got = resolve(
        &cat,
        "gpt-5.6-sol",
        "anthropic-clodex-gpt-5.6-sol:high[1m]",
        0,
    )
    .unwrap();
    assert_eq!(got.model.slug, "gpt-5.6-sol");
}

#[test]
fn claude_code_id_tags_canonical_without_carrier_prefix() {
    assert_eq!(
        claude_code_id("gpt-5.6-sol:medium"),
        "gpt-5.6-sol:medium[1m]"
    );
}

#[test]
fn context_window_markers_are_stripped_case_insensitively() {
    assert_eq!(
        strip_context_window_markers("a[1M]b[2m][3m][1m"),
        "ab[3m][1m"
    );
    assert_eq!(strip_context_window_markers("[[1m]"), "[");
}

#[test]
fn resolve_rejects_malformed_model_ids() {
    let cat = fallback_catalog();
    for request in [
        "",
        ":",
        ":high",
        "gpt-5.6-sol:",
        "gpt-5.6-sol::fast",
        "gpt-5.6-sol:fast:high",
        "gpt-5.6-sol:fast:fast",
        "gpt-5.6-sol:high:slow",
        "gpt-5.6-sol:high:fast:extra",
        " gpt-5.6-sol",
        "gpt-5.6-sol high",
    ] {
        assert!(
            resolve(&cat, request, "gpt-5.6-sol:medium", 0).is_err(),
            "{request:?}"
        );
    }
}

#[test]
fn resolve_falls_back_without_alias_policy() {
    let cat = fallback_catalog();
    for (name, request, default_id, budget, slug, effort, fast) in [
        (
            "Claude alias uses configured default",
            "claude-opus-4-1",
            "gpt-5.6-sol:xhigh",
            0,
            "gpt-5.6-sol",
            "xhigh",
            false,
        ),
        (
            "requested effort wins during alias fallback",
            "claude-opus-4-1:low",
            "gpt-5.6-sol:xhigh",
            0,
            "gpt-5.6-sol",
            "low",
            false,
        ),
        (
            "requested effort and fast survive alias fallback",
            "claude-opus-4-1:high:fast",
            "gpt-5.6-sol:medium",
            0,
            "gpt-5.6-sol",
            "high",
            true,
        ),
        (
            "Claude fallback inherits default fast",
            "claude-opus-4-1",
            "gpt-5.6-sol:medium:fast",
            0,
            "gpt-5.6-sol",
            "medium",
            true,
        ),
    ] {
        let got = resolve(&cat, request, default_id, budget).unwrap();
        assert!(
            got.model.slug == slug && got.effort == effort && got.fast == fast,
            "{name}: {got:?}"
        );
    }
}

#[test]
fn resolve_rejects_unrecognized_non_claude_slugs() {
    let cat = fallback_catalog();
    for request in [
        "gpt-5.6-so1",
        "GPT-5.6-sol",
        "future-unknown-model",
        "future-unknown-model:fast",
        "future-unknown-model:high",
    ] {
        assert!(
            resolve(&cat, request, "gpt-5.6-sol:medium", 0).is_err(),
            "{request}"
        );
    }
}

#[test]
fn resolve_uses_catalog_claude_slug_over_prefix_alias() {
    let cat = catalog_of(vec![
        model("gpt-5.6-sol", "medium", &["medium", "high"]),
        model("claude-custom", "high", &["medium", "high"]),
    ]);
    let got = resolve(&cat, "claude-custom", "gpt-5.6-sol:medium", 0).unwrap();
    assert!(
        got.model.slug == "claude-custom" && got.effort == "high",
        "{got:?}"
    );
}

#[test]
fn resolve_known_model_does_not_inherit_default_fast() {
    let cat = fallback_catalog();
    let got = resolve(&cat, "gpt-5.6-sol", "gpt-5.6-sol:medium:fast", 0).unwrap();
    assert!(!got.fast && got.service_tier.is_empty(), "{got:?}");
}

#[test]
fn resolve_effort_precedence() {
    let cat = fallback_catalog();
    for (name, request, default_id, budget, want) in [
        (
            "explicit request over default and budget",
            "gpt-5.6-sol:high",
            "gpt-5.6-sol:xhigh",
            1024,
            "high",
        ),
        (
            "fallback default suffix over budget",
            "claude-opus-4-1",
            "gpt-5.6-sol:xhigh",
            1024,
            "xhigh",
        ),
        (
            "fallback budget over catalog default",
            "claude-opus-4-1",
            "gpt-5.6-sol",
            9000,
            "high",
        ),
        (
            "direct request does not inherit configured default suffix",
            "gpt-5.6-sol",
            "gpt-5.6-sol:xhigh",
            1024,
            "low",
        ),
        (
            "catalog default last",
            "gpt-5.6-sol",
            "gpt-5.6-sol:xhigh",
            0,
            "medium",
        ),
    ] {
        let got = resolve(&cat, request, default_id, budget).unwrap();
        assert_eq!(got.effort, want, "{name}");
    }
}

#[test]
fn resolve_thinking_budget_boundaries() {
    let cat = fallback_catalog();
    for (budget, want) in [
        (0, "medium"),
        (-1, "medium"),
        (1, "low"),
        (2048, "low"),
        (2049, "medium"),
        (8192, "medium"),
        (8193, "high"),
        (16384, "high"),
        (16385, "xhigh"),
        (32768, "xhigh"),
        (32769, "max"),
        (65536, "max"),
        (65537, "ultra"),
    ] {
        let got = resolve(&cat, "gpt-5.6-sol", "gpt-5.6-sol:medium", budget).unwrap();
        assert_eq!(got.effort, want, "budget {budget}");
    }
}

#[test]
fn resolve_projects_budget_onto_catalog_efforts() {
    let cat = fallback_catalog();
    let got = resolve(&cat, "gpt-6-luna", "gpt-5.6-sol:medium", 65537).unwrap();
    assert_eq!(got.effort, "max");

    let sparse = catalog_of(vec![model("sparse", "medium", &["medium", "max"])]);
    for (budget, want) in [(1, "medium"), (32768, "medium"), (32769, "max")] {
        let got = resolve(&sparse, "sparse", "sparse", budget).unwrap();
        assert_eq!(got.effort, want, "budget {budget}");
    }
}

#[test]
fn resolve_validates_explicit_and_default_efforts() {
    let cat = fallback_catalog();
    for (name, request, default_id) in [
        (
            "unsupported requested effort",
            "gpt-6-luna:ultra",
            "gpt-5.6-sol:medium",
        ),
        (
            "unsupported fallback default effort",
            "claude-opus-4-1",
            "gpt-6-luna:ultra",
        ),
        (
            "unknown requested effort",
            "gpt-5.6-sol:minimal",
            "gpt-5.6-sol:medium",
        ),
    ] {
        let error = resolve(&cat, request, default_id, 0).unwrap_err();
        assert!(error.to_string().contains("effort"), "{name}: {error}");
    }
}

#[test]
fn resolve_validates_fast_capability() {
    let cat = fallback_catalog();
    let got = resolve(&cat, "gpt-5.6-sol:fast", "gpt-5.6-sol:medium", 0).unwrap();
    assert!(got.fast && got.service_tier == "priority", "{got:?}");

    // Every model in the live catalog advertises a fast tier, so the rejection cases need a
    // catalog that explicitly contains a model without one.
    let nofast = catalog_of(vec![
        model("nofast", "medium", &["medium"]),
        Model {
            additional_speed_tiers: vec!["fast".into()],
            service_tiers: vec![priority_tier()],
            default_service_tier: "priority".into(),
            ..model("hasfast", "medium", &["medium"])
        },
    ]);
    for (name, request, default_id) in [
        (
            "model does not advertise fast",
            "nofast:fast",
            "hasfast:medium",
        ),
        (
            "fallback model does not advertise fast",
            "claude-opus-4-1:fast",
            "nofast:medium",
        ),
        ("default fast unsupported", "hasfast", "nofast:medium:fast"),
    ] {
        let error = resolve(&nofast, request, default_id, 0).unwrap_err();
        assert!(error.to_string().contains("fast"), "{name}: {error}");
    }

    for (name, m) in [
        (
            "missing priority service tier",
            Model {
                additional_speed_tiers: vec!["fast".into()],
                ..model("m", "medium", &["medium"])
            },
        ),
        (
            "missing fast speed tier",
            Model {
                service_tiers: vec![priority_tier()],
                ..model("m", "medium", &["medium"])
            },
        ),
    ] {
        let error = resolve(&catalog_of(vec![m]), "m:fast", "m", 0).unwrap_err();
        assert!(error.to_string().contains("fast"), "{name}: {error}");
    }
}

#[test]
fn resolve_rejects_invalid_default_id_even_when_request_is_known() {
    let cat = fallback_catalog();
    for default_id in [
        "missing-model:medium",
        "gpt-5.6-sol::fast",
        "gpt-6-luna:ultra",
    ] {
        assert!(
            resolve(&cat, "gpt-5.6-sol", default_id, 0).is_err(),
            "{default_id}"
        );
    }
}

#[test]
fn nearest_supported_floor_from_catalog() {
    let cat = fallback_catalog();
    for (slug, rejected, want) in [
        ("gpt-5.6-sol", "ultra", "max"),
        ("gpt-5.6-sol", "max", "xhigh"),
        ("gpt-5.6-luna", "ultra", "max"),
        ("gpt-6.2-sol", "max", "xhigh"),
        ("gpt-6.1-terra", "high", "medium"),
    ] {
        let m = cat.find(slug).expect("fixture model missing");
        assert_eq!(
            nearest_supported_floor(m, rejected).unwrap(),
            want,
            "{slug}/{rejected}"
        );
    }
}

#[test]
fn nearest_supported_floor_uses_sparse_catalog_and_excludes_rejected_level() {
    let m = Model {
        slug: "sparse".into(),
        supported_reasoning_levels: levels(&["low", "xhigh"]),
        ..Model::default()
    };
    for (rejected, want) in [("max", "xhigh"), ("high", "low"), ("xhigh", "low")] {
        assert_eq!(
            nearest_supported_floor(&m, rejected).unwrap(),
            want,
            "{rejected}"
        );
    }
    for rejected in ["low", "unknown"] {
        assert!(nearest_supported_floor(&m, rejected).is_err(), "{rejected}");
    }
}

#[test]
fn resolve_gpt6() {
    let cat = fallback_catalog();
    let full = ["low", "medium", "high", "xhigh", "max", "ultra"];
    let with_persistent = [
        "low",
        "medium",
        "high",
        "xhigh",
        "max",
        "ultra",
        "persistent",
    ];
    let up_to_max = ["low", "medium", "high", "xhigh", "max"];
    let cases: [(&str, &str, &[&str], &[&str]); 8] = [
        (
            "gpt-6.3-astra",
            "low",
            &with_persistent,
            &["none", "disabled"],
        ),
        ("gpt-6.2-sol", "medium", &full, &["none"]),
        ("gpt-6.2-astra", "low", &full, &["none"]),
        ("gpt-6.1-terra", "low", &full, &["none"]),
        ("gpt-6.1-sol", "medium", &full, &["none"]),
        ("gpt-6-sol", "medium", &full, &["none"]),
        ("gpt-6-astra", "medium", &full, &["none"]),
        ("gpt-6-luna", "medium", &up_to_max, &["none", "ultra"]),
    ];
    for (slug, default_effort, efforts, unsupported) in cases {
        for effort in efforts {
            for suffix in ["", ":fast"] {
                let canonical = format!("{slug}:{effort}{suffix}");
                for id in [
                    canonical.clone(),
                    claude_code_id(&canonical),
                    claude_carrier_id(&canonical),
                ] {
                    let got = resolve(&cat, &id, "gpt-5.6-sol:medium", 0).unwrap();
                    assert_eq!(got.canonical_id(), canonical, "Resolve({id})");
                    assert!(
                        got.fast == !suffix.is_empty()
                            && (!got.fast || got.service_tier == "priority"),
                        "{got:?}"
                    );
                }
            }
        }
        let got = resolve(&cat, slug, slug, 0).unwrap();
        assert!(
            got.canonical_id() == format!("{slug}:{default_effort}") && got.service_tier.is_empty(),
            "default selection {got:?}"
        );
        for effort in unsupported {
            assert!(
                resolve(&cat, &format!("{slug}:{effort}"), slug, 0).is_err(),
                "unsupported effort {effort} accepted"
            );
        }
    }
}

#[test]
fn resolve_configured_default_uses_visible_model_when_built_in_is_missing() {
    let full = fallback_catalog();
    let astra = full.find("gpt-6-astra").unwrap().clone();
    let terra = full.find("gpt-6.1-terra").unwrap().clone();
    let cat = catalog_of(vec![
        Model {
            slug: "unlisted".into(),
            visibility: "hide".into(),
            priority: 1,
            ..Model::default()
        },
        astra,
        terra,
    ]);
    const BUILT_IN: &str = "gpt-6.2-sol:medium";

    let got = resolve_configured_default(&cat, BUILT_IN, false).unwrap();
    assert_eq!(got, "gpt-6.1-terra");
    let selection = resolve(&cat, "claude-sonnet", &got, 0).unwrap();
    assert!(
        selection.canonical_id() == "gpt-6.1-terra:low" && selection.service_tier.is_empty(),
        "{selection:?}"
    );
    assert!(
        resolve_configured_default(&cat, BUILT_IN, true).is_err(),
        "absent explicit model accepted"
    );
    assert!(
        resolve_configured_default(&cat, "gpt-6.1-terra:none", false).is_err(),
        "unsupported effort on present model accepted"
    );
    assert!(
        resolve_configured_default(&catalog_of(cat.models[..1].to_vec()), BUILT_IN, false).is_err(),
        "hidden model selected as default"
    );
    assert_eq!(
        resolve_configured_default(&full, BUILT_IN, false).unwrap(),
        BUILT_IN
    );
}

#[test]
fn resolve_with_effort_uses_request_tier_before_configured_and_thinking_effort() {
    let cat = fallback_catalog();
    const CONFIGURED: &str = "gpt-6.2-sol:medium";
    for (requested, effort, want) in [
        ("claude-sonnet", "high", "gpt-6.2-sol:high"),
        ("claude-sonnet", "", "gpt-6.2-sol:medium"),
        ("gpt-6.1-terra", "high", "gpt-6.1-terra:high"),
        ("gpt-6.1-terra", "", "gpt-6.1-terra:low"),
        ("gpt-6.1-terra:max:fast", "high", "gpt-6.1-terra:max:fast"),
    ] {
        let got = resolve_with_effort(&cat, requested, CONFIGURED, effort, 512).unwrap();
        assert_eq!(
            got.canonical_id(),
            want,
            "model={requested} effort={effort}"
        );
    }
    assert!(
        resolve_with_effort(&cat, "gpt-6-luna", CONFIGURED, "ultra", 0).is_err(),
        "unsupported request effort accepted"
    );
}

#[test]
fn error_texts_match_go() {
    let cat = fallback_catalog();
    let error = |request: &str, default_id: &str| {
        resolve(&cat, request, default_id, 0)
            .unwrap_err()
            .to_string()
    };
    assert_eq!(
        error("gpt-5.6-sol::fast", "gpt-5.6-sol"),
        r#"invalid requested model ID "gpt-5.6-sol::fast": model ID components must not be empty"#
    );
    assert_eq!(
        error("future", "gpt-5.6-sol"),
        r#"requested model "future" is not present in catalog"#
    );
    assert_eq!(
        error("gpt-6-luna:ultra", "gpt-5.6-sol"),
        r#"model "gpt-6-luna" does not support effort "ultra""#
    );
    assert_eq!(
        error("gpt-5.6-sol", "gpt-6-luna:ultra"),
        r#"default model "gpt-6-luna" does not support effort "ultra""#
    );
    assert_eq!(
        error("gpt-5.6-sol", "missing"),
        r#"default model "missing" is not present in catalog"#
    );
    assert_eq!(
        error("gpt-5.6-sol", "a:b:c:d"),
        r#"invalid default model ID "a:b:c:d": expected slug[:effort][:fast]"#
    );
}

#[test]
fn responses_effort_and_launcher_id() {
    let cat = fallback_catalog();
    let selection = resolve(&cat, "gpt-6.3-astra:ultra", "gpt-5.6-sol", 0).unwrap();
    assert_eq!(selection.responses_effort(), "xhigh");
    assert_eq!(selection.launcher_id(), "gpt-6.3-astra:ultra[1m]");
    let persistent = resolve(&cat, "gpt-6.3-astra:persistent", "gpt-5.6-sol", 0).unwrap();
    assert_eq!(persistent.responses_effort(), "disabled");
    let unpinned = resolve(&cat, "gpt-6.3-astra:fast", "gpt-5.6-sol", 0).unwrap();
    assert_eq!(unpinned.launcher_id(), "gpt-6.3-astra:fast[1m]");
    let alias = resolve(&cat, "claude-x", "gpt-6.2-sol:high", 0).unwrap();
    assert_eq!(alias.launcher_id(), "gpt-6.2-sol:high[1m]");
}
