//! Manifest loading (YAML / JSON), event schema validation, and compiled rule sets.

use crate::error::Error;
use crate::query::{
    AttrPred, CompiledRule, EventPattern, Operand, RuleMode, parse_and_compile_query,
};
use crate::value::Value;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Declared scalar type for an event attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AttrType {
    #[serde(alias = "str")]
    String,
    #[serde(alias = "i64", alias = "integer")]
    Int,
    #[serde(alias = "boolean")]
    Bool,
}

impl AttrType {
    pub fn as_str(self) -> &'static str {
        match self {
            AttrType::String => "string",
            AttrType::Int => "int",
            AttrType::Bool => "bool",
        }
    }

    pub fn matches(self, v: &Value) -> bool {
        matches!(
            (self, v),
            (AttrType::String, Value::Str(_))
                | (AttrType::Int, Value::Int(_))
                | (AttrType::Bool, Value::Bool(_))
        )
    }
}

/// Event attribute schema (`attrs: { tx: int }` or shorthand `{ tx: int }`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventSchema {
    pub attrs: BTreeMap<String, AttrType>,
}

/// Raw YAML/JSON event entry accepting either `{ attrs: { ... } }`, `{ fields: { ... } }`,
/// or a direct `{ key: type }` map.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWrappedEventSchema {
    #[serde(default, alias = "fields")]
    attrs: BTreeMap<String, AttrType>,
    #[serde(default)]
    #[allow(dead_code)]
    description: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum RawEventSchema {
    Direct(BTreeMap<String, AttrType>),
    Wrapped(RawWrappedEventSchema),
}

impl From<RawEventSchema> for EventSchema {
    fn from(raw: RawEventSchema) -> Self {
        match raw {
            RawEventSchema::Wrapped(w) => EventSchema { attrs: w.attrs },
            RawEventSchema::Direct(attrs) => EventSchema { attrs },
        }
    }
}

/// Raw YAML/JSON rule entry.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    description: String,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default, alias = "expr", alias = "rule", alias = "source")]
    query: Option<String>,
    #[serde(default)]
    never: Option<String>,
    #[serde(default)]
    always: Option<String>,
    #[serde(default)]
    eventually: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum RawRules {
    List(Vec<RawRule>),
    Map(BTreeMap<String, RawRuleOrString>),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum RawRuleOrString {
    Query(String),
    Entry(Box<RawRule>),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    #[serde(default)]
    events: BTreeMap<String, RawEventSchema>,
    #[serde(default)]
    rules: Option<RawRules>,
}

/// Immutable, compiled set of rules and event schemas (`Send + Sync`, cheap to reuse across runs).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompiledRuleSet {
    pub events: BTreeMap<String, EventSchema>,
    pub rules: Vec<CompiledRule>,
}

impl CompiledRuleSet {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// All event schema names (or wildcard patterns) referenced by manifest rules.
    pub fn referenced_schemas(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for rule in &self.rules {
            rule.body.visit_atoms(&mut |pat| {
                out.insert(pat.kind.clone());
            });
        }
        out
    }

    /// Load and compile a manifest from disk (`.yaml`, `.yml`, or `.json`).
    pub fn from_file(path: &Path) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error::Io(format!("{}: {e}", path.display())))?;
        let is_json = path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        if is_json {
            Self::from_json_str(&text)
        } else {
            Self::from_yaml_str(&text)
        }
    }

    /// Parse and compile a YAML manifest (`rules.yaml`).
    pub fn from_yaml_str(yaml: &str) -> Result<Self, Error> {
        let raw: RawManifest =
            serde_norway::from_str(yaml).map_err(|e| Error::Manifest(e.to_string()))?;
        Self::compile_raw(raw)
    }

    /// Parse and compile a JSON manifest (`rules.json`).
    pub fn from_json_str(json: &str) -> Result<Self, Error> {
        let raw: RawManifest =
            serde_json::from_str(json).map_err(|e| Error::Manifest(e.to_string()))?;
        Self::compile_raw(raw)
    }

    fn compile_raw(raw: RawManifest) -> Result<Self, Error> {
        let events: BTreeMap<String, EventSchema> = raw
            .events
            .into_iter()
            .map(|(k, v)| (k, EventSchema::from(v)))
            .collect();

        let entries: Vec<(Option<String>, RawRule)> = match raw.rules {
            None => Vec::new(),
            Some(RawRules::List(list)) => list.into_iter().map(|r| (None, r)).collect(),
            Some(RawRules::Map(map)) => map
                .into_iter()
                .map(|(k, v)| match v {
                    RawRuleOrString::Query(q) => (
                        Some(k),
                        RawRule {
                            id: None,
                            description: String::new(),
                            origin: None,
                            query: Some(q),
                            never: None,
                            always: None,
                            eventually: None,
                        },
                    ),
                    RawRuleOrString::Entry(r) => (Some(k), *r),
                })
                .collect(),
        };

        let mut seen_ids = BTreeSet::new();
        let mut rules = Vec::with_capacity(entries.len());

        for (idx, (map_key, r)) in entries.into_iter().enumerate() {
            let id =
                r.id.or(map_key)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        Error::Manifest(format!("rule at index {idx} is missing a non-empty `id`"))
                    })?;
            if !seen_ids.insert(id.clone()) {
                return Err(Error::DuplicateRule(id));
            }

            let origin = r.origin.unwrap_or_else(|| "manifest".to_string());

            let modes_set = [
                r.query.is_some(),
                r.never.is_some(),
                r.always.is_some(),
                r.eventually.is_some(),
            ]
            .into_iter()
            .filter(|&x| x)
            .count();

            if modes_set != 1 {
                return Err(Error::Manifest(format!(
                    "rule `{id}` must specify exactly one of `query`, `never`, `always`, or `eventually`"
                )));
            }

            let (explicit_mode, src) = if let Some(q) = r.query {
                (None, q)
            } else if let Some(q) = r.never {
                (Some(RuleMode::Never), q)
            } else if let Some(q) = r.always {
                (Some(RuleMode::Always), q)
            } else {
                (Some(RuleMode::Eventually), r.eventually.unwrap())
            };

            let compiled =
                parse_and_compile_query(&id, &r.description, &origin, explicit_mode, &src)?;
            validate_rule_against_schema(&compiled, &events)?;
            rules.push(compiled);
        }

        Ok(Self { events, rules })
    }
}

fn validate_rule_against_schema(
    rule: &CompiledRule,
    schemas: &BTreeMap<String, EventSchema>,
) -> Result<(), Error> {
    if schemas.is_empty() {
        return Ok(());
    }
    let mut err: Option<Error> = None;
    let mut var_types: BTreeMap<String, AttrType> = BTreeMap::new();

    rule.body.visit_atoms(&mut |pat: &EventPattern| {
        if err.is_some() {
            return;
        }
        // Built-in `patina.*` events are always allowed even when not explicitly listed in `events:`.
        let matching_schemas: Vec<(&String, &EventSchema)> = if pat.is_wildcard() {
            schemas
                .iter()
                .filter(|(k, _)| pat.matches_kind(k))
                .collect()
        } else {
            schemas
                .get_key_value(&pat.kind)
                .into_iter()
                .collect()
        };
        if matching_schemas.is_empty() {
            if !pat.kind.starts_with("patina.") {
                err = Some(Error::schema(
                    &rule.id,
                    format!(
                        "undeclared event `{}` (declared events: {})",
                        pat.kind,
                        join_keys(schemas)
                    ),
                ));
            }
            return;
        }
        for (_, schema) in matching_schemas {
            for AttrPred { attr, rhs, .. } in &pat.preds {
                let Some(&declared_ty) = schema.attrs.get(attr) else {
                    err = Some(Error::schema(
                        &rule.id,
                        format!("event `{}` has no declared attribute `{attr}`", pat.kind),
                    ));
                    return;
                };
                match rhs {
                    Operand::Literal(val) => {
                        if !declared_ty.matches(val) {
                            err = Some(Error::schema(
                                &rule.id,
                                format!(
                                    "event `{}` attribute `{attr}` expects `{}`, got `{}` ({val})",
                                    pat.kind,
                                    declared_ty.as_str(),
                                    val.type_name()
                                ),
                            ));
                            return;
                        }
                    }
                    Operand::Var(var) => {
                        if let Some(&prev_ty) = var_types.get(var) {
                            if prev_ty != declared_ty {
                                err = Some(Error::schema(
                                    &rule.id,
                                    format!(
                                        "variable `${var}` used with conflicting types `{}` and `{}`",
                                        prev_ty.as_str(),
                                        declared_ty.as_str()
                                    ),
                                ));
                                return;
                            }
                        } else {
                            var_types.insert(var.clone(), declared_ty);
                        }
                    }
                }
            }
        }
    });

    if let Some(e) = err { Err(e) } else { Ok(()) }
}

fn join_keys(m: &BTreeMap<String, EventSchema>) -> String {
    m.keys().cloned().collect::<Vec<_>>().join(", ")
}
