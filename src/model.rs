//! Port of Go package `internal/model`: resolves external model IDs against the Codex model
//! catalog.

use std::fmt;

use crate::catalog::{Catalog, Model};
use crate::util::go_quote;

const FAST_SUFFIX: &str = "fast";
const FAST_SERVICE_TIER: &str = "priority";
const CLAUDE_CARRIER_PREFIX: &str = "anthropic-clodex-";
const CLAUDE_CARRIER_SUFFIX: &str = "[1m]";
const LOW_BUDGET_MAX: i64 = 2048;
const MEDIUM_BUDGET_MAX: i64 = 8192;
const HIGH_BUDGET_MAX: i64 = 16384;
const XHIGH_BUDGET_MAX: i64 = 32768;
const MAX_BUDGET_MAX: i64 = 65536;

/// Owner-approved vocabulary for ranking thinking budget thresholds and finding lower tiers.
/// It is not an effort allowlist; every supported effort still comes from
/// [`Model::supported_reasoning_levels`].
const THINKING_BUDGET_TIER_ORDER: [&str; 6] = ["low", "medium", "high", "xhigh", "max", "ultra"];

/// A model selection failure; Display is the Go error text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl Error {
    fn new(message: impl Into<String>) -> Error {
        Error(message.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// One catalog-validated backend model choice.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Selection {
    pub model: Model,
    pub effort: String,
    pub fast: bool,
    pub service_tier: String,
    effort_pinned: bool,
}

impl Selection {
    /// The fully explicit catalog ID this selection represents.
    pub fn canonical_id(&self) -> String {
        let mut id = self.model.slug.clone();
        if !self.effort.is_empty() {
            id.push(':');
            id.push_str(&self.effort);
        }
        if self.fast {
            id.push_str(":fast");
        }
        id
    }

    /// Resolves Codex presets without changing the selected Claude ID.
    pub fn responses_effort(&self) -> String {
        match self.effort.as_str() {
            "persistent" => "disabled".into(),
            "ultra" => {
                let preferred = &self.model.multi_agent_reasoning_effort;
                if !preferred.is_empty()
                    && preferred != "ultra"
                    && supports_effort(&self.model, preferred)
                {
                    return preferred.clone();
                }
                "max".into()
            }
            _ => self.effort.clone(),
        }
    }

    /// Keeps explicit effort pins while letting Claude Code send its own effort for models
    /// selected without a suffix.
    pub fn launcher_id(&self) -> String {
        let mut selection = self.clone();
        if !selection.effort_pinned {
            selection.effort.clear();
        }
        claude_code_id(&selection.canonical_id())
    }
}

/// Mechanically wraps one canonical Clodex ID in a model name Claude Code discovers and treats
/// as one-million-context capable. The actual auto-compaction window remains the catalog
/// context supplied separately.
pub fn claude_carrier_id(canonical_id: &str) -> String {
    format!(
        "{CLAUDE_CARRIER_PREFIX}{}{CLAUDE_CARRIER_SUFFIX}",
        strip_context_window_markers(canonical_id)
    )
}

/// The model name Clodex's launcher sets in Claude Code's environment. Current Claude Code
/// builds strip [1m] themselves and no longer require an anthropic- prefix for unknown-model
/// discovery.
pub fn claude_code_id(canonical_id: &str) -> String {
    format!(
        "{}{CLAUDE_CARRIER_SUFFIX}",
        strip_context_window_markers(canonical_id)
    )
}

/// Reverses [`claude_carrier_id`]. It performs no model policy; [`resolve`] still parses and
/// validates the recovered ID against the catalog.
pub fn canonical_id_from_claude_carrier(carrier_id: &str) -> Option<String> {
    let id = strip_context_window_markers(carrier_id);
    let canonical = id.strip_prefix(CLAUDE_CARRIER_PREFIX)?;
    if canonical.is_empty() {
        return None;
    }
    Some(canonical.to_owned())
}

/// Removes every `(?i)\[(?:1|2)m\]`.
fn strip_context_window_markers(id: &str) -> String {
    if !id.contains('[') {
        return id.to_owned();
    }
    let mut out = String::with_capacity(id.len());
    let mut rest = id;
    while let Some(index) = rest.find('[') {
        out.push_str(&rest[..index]);
        let candidate = &rest[index..];
        let bytes = candidate.as_bytes();
        if bytes.len() >= 4
            && matches!(bytes[1], b'1' | b'2')
            && matches!(bytes[2], b'm' | b'M')
            && bytes[3] == b']'
        {
            rest = &candidate[4..];
        } else {
            out.push('[');
            rest = &candidate[1..];
        }
    }
    out.push_str(rest);
    out
}

fn normalize_external_id(id: &str) -> String {
    let stripped = strip_context_window_markers(id);
    canonical_id_from_claude_carrier(&stripped).unwrap_or(stripped)
}

#[derive(Clone, Debug, Default)]
struct ParsedId {
    slug: String,
    effort: String,
    fast: bool,
}

/// Selects a model and effort without applying model policy or aliases. Positive thinking
/// budgets map to low through ultra at inclusive boundaries 2048, 8192, 16384, 32768 and 65536
/// tokens. Unsupported budget tiers project downward onto efforts advertised by the selected
/// model.
pub fn resolve(
    cat: &Catalog,
    requested_id: &str,
    default_id: &str,
    thinking_budget: i64,
) -> Result<Selection, Error> {
    resolve_with_effort(cat, requested_id, default_id, "", thinking_budget)
}

/// Also accepts the request-level effort. An explicit model suffix takes precedence, then the
/// request-level effort, the configured alias default, and finally the thinking budget or
/// catalog default.
pub fn resolve_with_effort(
    cat: &Catalog,
    requested_id: &str,
    default_id: &str,
    request_effort: &str,
    thinking_budget: i64,
) -> Result<Selection, Error> {
    let (configured, default_model) = resolve_default(cat, default_id)?;
    let requested = parse_id(&normalize_external_id(requested_id)).map_err(|e| {
        Error::new(format!(
            "invalid requested model ID {}: {e}",
            go_quote(requested_id)
        ))
    })?;
    let found = cat.find(&requested.slug);
    let fallback = found.is_none() && requested.slug.starts_with("claude-");
    let selected_model = match found {
        Some(model) => model,
        None if fallback => default_model,
        None => {
            return Err(Error::new(format!(
                "requested model {} is not present in catalog",
                go_quote(&requested.slug)
            )));
        }
    };

    let mut effort = requested.effort.clone();
    if effort.is_empty() {
        effort = request_effort.to_owned();
    }
    if effort.is_empty() && fallback {
        effort.clone_from(&configured.effort);
    }
    if effort.is_empty() && thinking_budget > 0 {
        effort = effort_for_budget(selected_model, thinking_budget)?;
    }
    if effort.is_empty() {
        effort.clone_from(&selected_model.default_reasoning_level);
    }
    if !supports_effort(selected_model, &effort) {
        return Err(Error::new(format!(
            "model {} does not support effort {}",
            go_quote(&selected_model.slug),
            go_quote(&effort)
        )));
    }

    let fast = requested.fast || fallback && configured.fast;
    let mut selection = Selection {
        model: selected_model.clone(),
        effort,
        fast,
        service_tier: String::new(),
        effort_pinned: !requested.effort.is_empty() || fallback && !configured.effort.is_empty(),
    };
    if selection.fast {
        validate_fast(selected_model)
            .map_err(|e| Error::new(format!("model {}: {e}", go_quote(&selected_model.slug))))?;
        selection.service_tier = FAST_SERVICE_TIER.into();
    }
    Ok(selection)
}

/// Validates an explicit default or chooses the highest-priority visible model when the
/// built-in model is unavailable.
pub fn resolve_configured_default(
    cat: &Catalog,
    default_id: &str,
    explicit: bool,
) -> Result<String, Error> {
    let error = match resolve_default(cat, default_id) {
        Ok(_) => return Ok(default_id.to_owned()),
        Err(error) => error,
    };
    if explicit {
        return Err(error);
    }
    let Ok(configured) = parse_id(&normalize_external_id(default_id)) else {
        return Err(error);
    };
    if cat.find(&configured.slug).is_some() {
        return Err(error);
    }
    let mut best: Option<&Model> = None;
    for candidate in &cat.models {
        if candidate.visibility != "hide"
            && best.is_none_or(|best| best.slug.is_empty() || candidate.priority < best.priority)
        {
            best = Some(candidate);
        }
    }
    match best {
        Some(best) if !best.slug.is_empty() => Ok(best.slug.clone()),
        _ => Err(error),
    }
}

fn resolve_default<'a>(cat: &'a Catalog, default_id: &str) -> Result<(ParsedId, &'a Model), Error> {
    let configured = parse_id(&normalize_external_id(default_id)).map_err(|e| {
        Error::new(format!(
            "invalid default model ID {}: {e}",
            go_quote(default_id)
        ))
    })?;
    let Some(default_model) = cat.find(&configured.slug) else {
        return Err(Error::new(format!(
            "default model {} is not present in catalog",
            go_quote(&configured.slug)
        )));
    };
    if !configured.effort.is_empty() && !supports_effort(default_model, &configured.effort) {
        return Err(Error::new(format!(
            "default model {} does not support effort {}",
            go_quote(&configured.slug),
            go_quote(&configured.effort)
        )));
    }
    if configured.fast {
        validate_fast(default_model).map_err(|e| {
            Error::new(format!("default model {}: {e}", go_quote(&configured.slug)))
        })?;
    }
    Ok((configured, default_model))
}

/// The highest catalog-advertised effort strictly below `rejected`. Supports the one-time
/// backend effort-quirk retry and never returns the rejected level itself.
pub fn nearest_supported_floor(model: &Model, rejected: &str) -> Result<String, Error> {
    let Some(rejected_rank) = effort_rank(rejected) else {
        return Err(Error::new(format!(
            "cannot floor unknown effort {}",
            go_quote(rejected)
        )));
    };
    let mut best: Option<(usize, &str)> = None;
    for level in &model.supported_reasoning_levels {
        if let Some(rank) = effort_rank(&level.effort)
            && rank < rejected_rank
            && best.is_none_or(|(best_rank, _)| rank > best_rank)
        {
            best = Some((rank, &level.effort));
        }
    }
    match best {
        Some((_, effort)) if !effort.is_empty() => Ok(effort.to_owned()),
        _ => Err(Error::new(format!(
            "model {} has no supported effort below {}",
            go_quote(&model.slug),
            go_quote(rejected)
        ))),
    }
}

fn parse_id(value: &str) -> Result<ParsedId, &'static str> {
    if value.is_empty() {
        return Err("model ID must not be empty");
    }
    if value.chars().any(char::is_whitespace) {
        return Err("model ID must not contain whitespace");
    }
    let parts: Vec<&str> = value.split(':').collect();
    if parts.len() > 3 {
        return Err("expected slug[:effort][:fast]");
    }
    if parts.iter().any(|part| part.is_empty()) {
        return Err("model ID components must not be empty");
    }
    let mut parsed = ParsedId {
        slug: parts[0].to_owned(),
        ..ParsedId::default()
    };
    match parts[..] {
        [_] => {}
        [_, suffix] if suffix == FAST_SUFFIX => parsed.fast = true,
        [_, effort] => parsed.effort = effort.to_owned(),
        [_, effort, last] => {
            if effort == FAST_SUFFIX || last != FAST_SUFFIX {
                return Err("fast must be the final suffix after an effort");
            }
            parsed.effort = effort.to_owned();
            parsed.fast = true;
        }
        _ => unreachable!("at most three parts"),
    }
    Ok(parsed)
}

fn supports_effort(model: &Model, effort: &str) -> bool {
    model
        .supported_reasoning_levels
        .iter()
        .any(|level| level.effort == effort)
}

fn validate_fast(model: &Model) -> Result<(), &'static str> {
    let has_fast = model
        .additional_speed_tiers
        .iter()
        .any(|tier| tier == FAST_SUFFIX);
    let has_priority = model
        .service_tiers
        .iter()
        .any(|tier| tier.id == FAST_SERVICE_TIER);
    if !has_fast || !has_priority {
        return Err("fast requires advertised fast speed and priority service tiers");
    }
    Ok(())
}

fn effort_for_budget(model: &Model, budget: i64) -> Result<String, Error> {
    let target = if budget <= LOW_BUDGET_MAX {
        "low"
    } else if budget <= MEDIUM_BUDGET_MAX {
        "medium"
    } else if budget <= HIGH_BUDGET_MAX {
        "high"
    } else if budget <= XHIGH_BUDGET_MAX {
        "xhigh"
    } else if budget <= MAX_BUDGET_MAX {
        "max"
    } else {
        "ultra"
    };
    let target_rank = effort_rank(target).unwrap_or(0);
    let mut best: Option<(usize, &str)> = None;
    let mut lowest: Option<(usize, &str)> = None;
    for level in &model.supported_reasoning_levels {
        let Some(rank) = effort_rank(&level.effort) else {
            continue;
        };
        if lowest.is_none_or(|(lowest_rank, _)| rank < lowest_rank) {
            lowest = Some((rank, &level.effort));
        }
        if rank <= target_rank && best.is_none_or(|(best_rank, _)| rank > best_rank) {
            best = Some((rank, &level.effort));
        }
    }
    if let Some((_, effort)) = best.or(lowest) {
        return Ok(effort.to_owned());
    }
    Err(Error::new(format!(
        "model {} has no rankable reasoning efforts for thinking budget",
        go_quote(&model.slug)
    )))
}

fn effort_rank(effort: &str) -> Option<usize> {
    THINKING_BUDGET_TIER_ORDER
        .iter()
        .position(|candidate| *candidate == effort)
}

#[cfg(test)]
mod tests;
