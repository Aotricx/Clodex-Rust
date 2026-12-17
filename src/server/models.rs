use super::*;
#[derive(Debug)]
pub struct Model {
    pub id: String,
    pub display_name: String,
}
impl Model {
    pub fn to_json(&self) -> Value {
        json::obj([
            ("type", "model".into()),
            ("id", (&self.id).into()),
            ("display_name", (&self.display_name).into()),
        ])
    }
}
#[derive(Debug)]
pub struct ModelList {
    pub data: Vec<Model>,
    pub has_more: bool,
}
impl ModelList {
    pub fn to_json(&self) -> Value {
        let mut v = json::obj([
            (
                "data",
                Value::Array(self.data.iter().map(Model::to_json).collect()),
            ),
            ("has_more", self.has_more.into()),
        ]);
        if let Some(first) = self.data.first() {
            let m = v.as_object_mut().unwrap();
            m.insert("first_id", &first.id);
            m.insert("last_id", &self.data.last().unwrap().id);
        }
        v
    }
}
pub fn list_models(cat: &catalog::Catalog, q: &util::Values) -> Result<ModelList, RequestError> {
    let invalid = |s: &str| RequestError {
        status_code: 400,
        response: envelope("invalid_request_error", s),
    };
    let limit = match q.get("limit") {
        "" => 1000,
        s => s
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=1000).contains(n))
            .ok_or_else(|| invalid("limit must be an integer between 1 and 1000"))?,
    };
    let (after, before) = (q.get("after_id"), q.get("before_id"));
    if !after.is_empty() && !before.is_empty() {
        return Err(invalid("after_id and before_id are mutually exclusive"));
    }
    let mut data = expand_models(cat);
    for (key, id) in [("after_id", after), ("before_id", before)] {
        if id.is_empty() {
            continue;
        }
        let i = data.iter().position(|m| m.id == id).ok_or_else(|| {
            invalid(&format!(
                "{key} {} is not present in the model catalog",
                util::go_quote(id)
            ))
        })?;
        if key == "after_id" {
            data.drain(..=i);
        } else {
            data.truncate(i)
        }
    }
    let has_more = data.len() > limit;
    if has_more && !before.is_empty() {
        data.drain(..data.len() - limit);
    } else {
        data.truncate(limit)
    }
    Ok(ModelList { data, has_more })
}
pub(super) fn expand_models(cat: &catalog::Catalog) -> Vec<Model> {
    let mut data = vec![];
    for m in &cat.models {
        let name = if m.display_name.is_empty() {
            &m.slug
        } else {
            &m.display_name
        };
        let mut add = |id: String, display_name: String| {
            let carrier = model::claude_carrier_id(&id);
            data.push(Model {
                id,
                display_name: display_name.clone(),
            });
            data.push(Model {
                id: carrier,
                display_name,
            });
        };
        add(m.slug.clone(), name.clone());
        for l in &m.supported_reasoning_levels {
            add(
                format!("{}:{}", m.slug, l.effort),
                format!("{name} ({})", l.effort),
            )
        }
        if m.additional_speed_tiers.iter().any(|s| s == "fast")
            && m.service_tiers.iter().any(|s| s.id == "priority")
        {
            add(format!("{}:fast", m.slug), format!("{name} (fast)"));
            for l in &m.supported_reasoning_levels {
                add(
                    format!("{}:{}:fast", m.slug, l.effort),
                    format!("{name} ({}, fast)", l.effort),
                )
            }
        }
    }
    data
}
