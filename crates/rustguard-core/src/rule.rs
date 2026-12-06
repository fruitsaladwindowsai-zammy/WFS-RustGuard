use crate::flow::RuleEvalContext;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// AdGuard-style filter rule with extended syntax support.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FilterRule {
    /// Raw rule text.
    pub raw: String,
    /// Parsed rule type.
    pub rule_type: FilterRuleType,
    /// Modifiers applied to this rule.
    pub modifiers: RuleModifiers,
    /// Optional comment.
    pub comment: Option<String>,
}

/// Type of filter rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum FilterRuleType {
    /// Block network request (||example.com^)
    Network { pattern: String },
    /// Allowlist rule (@@||example.com^)
    Allowlist { pattern: String },
    /// Cosmetic element hiding (example.com##selector)
    Cosmetic { domain: String, selector: String },
    /// Extended CSS (#?# / #$#)
    ExtendedCss {
        domain: String,
        selector: String,
        payload: String,
    },
    /// HTML element removal ($$)
    HtmlRemoval { domain: String, selector: String },
    /// Scriptlet injection (##+js)
    Scriptlet {
        domain: String,
        scriptlet: String,
        args: Vec<String>,
    },
    /// DNS rule (||example.com^$dnstype=...)
    Dns {
        pattern: String,
        options: DnsRuleOptions,
    },
    /// Generic exception rule
    Exception { pattern: String },
}

/// DNS-specific rule options.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct DnsRuleOptions {
    pub dns_type: Option<String>,
    pub dns_rewrite: Option<String>,
    pub client: Option<String>,
    pub important: bool,
}

/// Modifiers that can be applied to rules.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct RuleModifiers {
    pub important: bool,
    pub bad_filter: bool,
    pub domain: Option<String>,
    pub third_party: Option<bool>,
    pub match_case: bool,
    pub collapse: bool,
    pub dns_type: Option<String>,
    pub dns_rewrite: Option<String>,
    pub client: Option<String>,
    pub remove_param: Vec<String>,
    pub header: Vec<(String, String)>,
    pub replace: Option<(String, String)>,
    pub csp: Option<String>,
    pub scriptlet: Option<String>,
}

/// Filter list metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FilterList {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub is_custom: bool,
    #[serde(default)]
    pub last_updated: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub checksum: Option<String>,
    #[serde(default)]
    pub rule_count: usize,
}

/// Dynamic Filtering Matrix (uBlock Origin style).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct DynamicMatrix {
    /// Rules are stored as "source|destination|type" -> action
    /// Source: * (all) or specific domain
    /// Destination: * (all) or specific domain
    /// Type: * (all), frame, script, image, stylesheet, etc.
    #[serde(default)]
    pub rules: HashMap<String, MatrixAction>,
    #[serde(default)]
    pub scope: MatrixScope,
}

/// Matrix action for dynamic filtering.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MatrixAction {
    Allow,
    Block,
    Noop,
    Inhert,
}

/// Matrix scope.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum MatrixScope {
    #[default]
    Global,
    BehindTheScene,
    ThirdParty,
    FirstParty,
}

/// Rule compiler output for efficient matching.
#[derive(Debug, Clone)]
pub struct CompiledRules {
    pub network_rules: Vec<CompiledNetworkRule>,
    pub cosmetic_rules: Vec<CompiledCosmeticRule>,
    pub extended_css_rules: Vec<CompiledExtendedCssRule>,
    pub html_removal_rules: Vec<CompiledHtmlRemovalRule>,
    pub scriptlet_rules: Vec<CompiledScriptletRule>,
    pub dns_rules: Vec<CompiledDnsRule>,
    pub exception_rules: Vec<CompiledExceptionRule>,
    pub dynamic_matrix: DynamicMatrix,
}

#[derive(Debug, Clone)]
pub struct CompiledNetworkRule {
    pub pattern: String,
    pub is_allowlist: bool,
    pub modifiers: RuleModifiers,
    pub regex: Option<regex::Regex>,
}

#[derive(Debug, Clone)]
pub struct CompiledCosmeticRule {
    pub domain: String,
    pub selector: String,
}

#[derive(Debug, Clone)]
pub struct CompiledExtendedCssRule {
    pub domain: String,
    pub selector: String,
    pub payload: String,
}

#[derive(Debug, Clone)]
pub struct CompiledHtmlRemovalRule {
    pub domain: String,
    pub selector: String,
}

#[derive(Debug, Clone)]
pub struct CompiledScriptletRule {
    pub domain: String,
    pub scriptlet: String,
    pub args: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CompiledDnsRule {
    pub pattern: String,
    pub is_allowlist: bool,
    pub options: DnsRuleOptions,
    pub regex: Option<regex::Regex>,
}

#[derive(Debug, Clone)]
pub struct CompiledExceptionRule {
    pub pattern: String,
    pub regex: Option<regex::Regex>,
}

/// Rule matcher trait for different rule types.
pub trait RuleMatcher {
    fn matches(&self, context: &RuleEvalContext) -> bool;
    fn action(&self) -> FilterAction;
}

/// Action to take when a rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterAction {
    Block,
    Allow,
    Cosmetic,
    ExtendedCss,
    HtmlRemoval,
    Scriptlet,
    DnsBlock,
    DnsRewrite,
    Exception,
}

/// Error types for rule parsing.
#[derive(Debug, thiserror::Error)]
pub enum RuleParseError {
    #[error("Invalid rule syntax: {0}")]
    InvalidSyntax(String),
    #[error("Invalid regex: {0}")]
    InvalidRegex(#[from] regex::Error),
    #[error("Unknown modifier: {0}")]
    UnknownModifier(String),
}
