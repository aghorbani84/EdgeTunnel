use std::net::IpAddr;

use idna::domain_to_ascii;
use ipnet::IpNet;
use thiserror::Error;

/// A normalized IDNA domain name in ASCII form (A-labels).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DomainName(String);

impl DomainName {
    /// Parse and normalize a DNS name. URL syntax, IP literals, wildcards, empty
    /// labels, and invalid hostname labels are rejected.
    pub fn parse(input: &str) -> Result<Self, DomainNameError> {
        let trimmed = input.trim();
        let candidate = trimmed.strip_suffix('.').unwrap_or(trimmed);

        if candidate.is_empty()
            || candidate.len() > 253
            || candidate.ends_with('.')
            || candidate.parse::<IpAddr>().is_ok()
            || candidate.chars().any(char::is_whitespace)
            || candidate
                .chars()
                .any(|ch| matches!(ch, '/' | '\\' | '@' | ':' | '*'))
        {
            return Err(DomainNameError::InvalidSyntax);
        }

        let ascii = domain_to_ascii(candidate)
            .map_err(|_| DomainNameError::InvalidIdna)?
            .to_ascii_lowercase();

        if ascii.len() > 253 {
            return Err(DomainNameError::TooLong);
        }

        for label in ascii.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            {
                return Err(DomainNameError::InvalidLabel);
            }
        }

        Ok(Self(ascii))
    }

    /// Return the normalized ASCII representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn is_within_suffix(&self, suffix: &Self) -> bool {
        self == suffix
            || self
                .0
                .strip_suffix(suffix.as_str())
                .is_some_and(|prefix| prefix.ends_with('.'))
    }
}

impl std::fmt::Display for DomainName {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum DomainNameError {
    #[error("domain name has invalid syntax")]
    InvalidSyntax,
    #[error("domain name cannot be converted to IDNA ASCII")]
    InvalidIdna,
    #[error("domain name exceeds the DNS length limit")]
    TooLong,
    #[error("domain name contains an invalid label")]
    InvalidLabel,
}

/// The route selected for a destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteAction {
    Direct,
    Proxy,
    Block,
}

/// Policy origin determines precedence before matcher specificity is considered.
///
/// The inner value is private so external configuration cannot forge the
/// highest-priority security origin. Only this crate may create that origin.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RuleSource(u8);

impl RuleSource {
    /// Explicit user rule for one domain or network.
    pub const USER_EXPLICIT: Self = Self(1);
    /// User-defined policy group.
    pub const USER_POLICY: Self = Self(2);
    /// Region-derived rule supplied by a separately verified dataset.
    pub const REGIONAL: Self = Self(3);
    /// Broad category rule supplied by a separately verified dataset.
    pub const CATEGORY: Self = Self(4);
    /// Mandatory local safety policy; inaccessible to external configuration.
    pub(crate) const SECURITY: Self = Self(0);

    /// Whether this source is reserved for mandatory local security policy.
    #[must_use]
    pub const fn is_security(self) -> bool {
        self.0 == Self::SECURITY.0
    }

    const fn precedence(self) -> u8 {
        self.0
    }
}

/// A rule matcher. Domain suffix matching is label-boundary aware.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuleMatcher {
    DomainExact(DomainName),
    DomainSuffix(DomainName),
    IpNetwork(IpNet),
}

impl RuleMatcher {
    fn matches(&self, destination: &Destination) -> bool {
        match self {
            Self::DomainExact(expected) => destination.domain.as_ref() == Some(expected),
            Self::DomainSuffix(suffix) => destination
                .domain
                .as_ref()
                .is_some_and(|domain| domain.is_within_suffix(suffix)),
            Self::IpNetwork(network) => destination
                .ip
                .is_some_and(|address| network.contains(&address)),
        }
    }

    fn specificity(&self) -> (u8, u16) {
        match self {
            Self::DomainExact(domain) => (
                3,
                u16::try_from(domain.as_str().matches('.').count()).unwrap_or(u16::MAX),
            ),
            Self::DomainSuffix(domain) => (
                2,
                u16::try_from(domain.as_str().matches('.').count()).unwrap_or(u16::MAX),
            ),
            Self::IpNetwork(network) => (1, u16::from(network.prefix_len())),
        }
    }
}

/// A validated routing rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutingRule {
    id: String,
    source: RuleSource,
    matcher: RuleMatcher,
    action: RouteAction,
    enabled: bool,
}

impl RoutingRule {
    pub fn new(
        id: impl Into<String>,
        source: RuleSource,
        matcher: RuleMatcher,
        action: RouteAction,
    ) -> Result<Self, RuleError> {
        let id = id.into();
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            return Err(RuleError::InvalidId);
        }

        Ok(Self {
            id,
            source,
            matcher,
            action,
            enabled: true,
        })
    }

    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum RuleError {
    #[error("rule ID must contain 1–64 ASCII letters, digits, dots, underscores, or hyphens")]
    InvalidId,
}

/// A destination after parsing by the network adapter.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Destination {
    domain: Option<DomainName>,
    ip: Option<IpAddr>,
}

impl Destination {
    #[must_use]
    pub fn domain(domain: DomainName) -> Self {
        Self {
            domain: Some(domain),
            ip: None,
        }
    }

    #[must_use]
    pub fn ip(ip: IpAddr) -> Self {
        Self {
            domain: None,
            ip: Some(ip),
        }
    }

    #[must_use]
    pub fn with_ip(mut self, ip: IpAddr) -> Self {
        self.ip = Some(ip);
        self
    }
}

/// The result of evaluating a routing policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutingDecision {
    pub action: RouteAction,
    pub matched_rule: Option<String>,
}

/// An immutable policy. Rules are validated and ordered once at construction.
#[derive(Clone, Debug)]
pub struct RoutingPolicy {
    rules: Vec<RoutingRule>,
    default_action: RouteAction,
}

impl RoutingPolicy {
    pub const MAX_RULES: usize = 50_000;

    pub fn new(
        mut rules: Vec<RoutingRule>,
        default_action: RouteAction,
    ) -> Result<Self, PolicyError> {
        if rules.len() > Self::MAX_RULES {
            return Err(PolicyError::TooManyRules {
                actual: rules.len(),
                maximum: Self::MAX_RULES,
            });
        }

        let mut ids = std::collections::HashSet::with_capacity(rules.len());
        for rule in &rules {
            if !ids.insert(rule.id.as_str()) {
                return Err(PolicyError::DuplicateRuleId(rule.id.clone()));
            }
        }

        rules.sort_by(|left, right| {
            left.source
                .precedence()
                .cmp(&right.source.precedence())
                .then_with(|| right.matcher.specificity().cmp(&left.matcher.specificity()))
                .then_with(|| left.id.cmp(&right.id))
        });

        Ok(Self {
            rules,
            default_action,
        })
    }

    /// Evaluate rules in deterministic precedence order.
    #[must_use]
    pub fn evaluate(&self, destination: &Destination) -> RoutingDecision {
        self.rules
            .iter()
            .find(|rule| rule.enabled && rule.matcher.matches(destination))
            .map_or(
                RoutingDecision {
                    action: self.default_action,
                    matched_rule: None,
                },
                |rule| RoutingDecision {
                    action: rule.action,
                    matched_rule: Some(rule.id.clone()),
                },
            )
    }
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum PolicyError {
    #[error("duplicate routing rule ID: {0}")]
    DuplicateRuleId(String),
    #[error("routing policy contains {actual} rules; maximum is {maximum}")]
    TooManyRules { actual: usize, maximum: usize },
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn domain(value: &str) -> DomainName {
        DomainName::parse(value).expect("test domain must be valid")
    }

    fn rule(
        id: &str,
        source: RuleSource,
        matcher: RuleMatcher,
        action: RouteAction,
    ) -> RoutingRule {
        RoutingRule::new(id, source, matcher, action).expect("test rule must be valid")
    }

    #[test]
    fn normalizes_unicode_and_case() {
        let parsed = domain("  BÜCHER.example. ");
        assert_eq!(parsed.as_str(), "xn--bcher-kva.example");
    }

    #[test]
    fn rejects_ip_literals_as_domain_names() {
        assert_eq!(
            DomainName::parse("127.0.0.1"),
            Err(DomainNameError::InvalidSyntax)
        );
        assert_eq!(
            DomainName::parse("2001:db8::1"),
            Err(DomainNameError::InvalidSyntax)
        );
    }

    #[test]
    fn rejects_url_syntax_and_wildcards() {
        assert_eq!(
            DomainName::parse("https://example.com"),
            Err(DomainNameError::InvalidSyntax)
        );
        assert_eq!(
            DomainName::parse("*.example.com"),
            Err(DomainNameError::InvalidSyntax)
        );
        assert_eq!(
            DomainName::parse("example.com.."),
            Err(DomainNameError::InvalidSyntax)
        );
    }

    #[test]
    fn suffix_matching_respects_label_boundaries() {
        let policy = RoutingPolicy::new(
            vec![rule(
                "regional-example",
                RuleSource::REGIONAL,
                RuleMatcher::DomainSuffix(domain("example.com")),
                RouteAction::Direct,
            )],
            RouteAction::Proxy,
        )
        .expect("policy must be valid");

        assert_eq!(
            policy
                .evaluate(&Destination::domain(domain("api.example.com")))
                .action,
            RouteAction::Direct
        );
        assert_eq!(
            policy
                .evaluate(&Destination::domain(domain("notexample.com")))
                .action,
            RouteAction::Proxy
        );
    }

    #[test]
    fn exact_domain_rule_precedes_suffix_rule_with_same_source() {
        let policy = RoutingPolicy::new(
            vec![
                rule(
                    "suffix",
                    RuleSource::USER_POLICY,
                    RuleMatcher::DomainSuffix(domain("example.com")),
                    RouteAction::Direct,
                ),
                rule(
                    "exact",
                    RuleSource::USER_POLICY,
                    RuleMatcher::DomainExact(domain("api.example.com")),
                    RouteAction::Proxy,
                ),
            ],
            RouteAction::Block,
        )
        .expect("policy must be valid");

        let decision = policy.evaluate(&Destination::domain(domain("api.example.com")));
        assert_eq!(decision.action, RouteAction::Proxy);
        assert_eq!(decision.matched_rule.as_deref(), Some("exact"));
    }

    #[test]
    fn security_policy_precedes_explicit_user_rule() {
        let policy = RoutingPolicy::new(
            vec![
                rule(
                    "user-allow",
                    RuleSource::USER_EXPLICIT,
                    RuleMatcher::DomainExact(domain("restricted.example")),
                    RouteAction::Direct,
                ),
                rule(
                    "safety-block",
                    RuleSource::SECURITY,
                    RuleMatcher::DomainExact(domain("restricted.example")),
                    RouteAction::Block,
                ),
            ],
            RouteAction::Proxy,
        )
        .expect("policy must be valid");

        assert_eq!(
            policy
                .evaluate(&Destination::domain(domain("restricted.example")))
                .action,
            RouteAction::Block
        );
    }

    #[test]
    fn ipv4_and_ipv6_networks_are_matched() {
        let policy = RoutingPolicy::new(
            vec![
                rule(
                    "v4-private",
                    RuleSource::USER_EXPLICIT,
                    RuleMatcher::IpNetwork("10.0.0.0/8".parse().expect("valid CIDR")),
                    RouteAction::Direct,
                ),
                rule(
                    "v6-local",
                    RuleSource::USER_EXPLICIT,
                    RuleMatcher::IpNetwork("2001:db8::/32".parse().expect("valid CIDR")),
                    RouteAction::Block,
                ),
            ],
            RouteAction::Proxy,
        )
        .expect("policy must be valid");

        assert_eq!(
            policy
                .evaluate(&Destination::ip(IpAddr::V4(Ipv4Addr::new(10, 4, 3, 2))))
                .action,
            RouteAction::Direct
        );
        let ipv6 = "2001:db8::1".parse::<Ipv6Addr>().expect("valid IPv6");
        assert_eq!(
            policy.evaluate(&Destination::ip(IpAddr::V6(ipv6))).action,
            RouteAction::Block
        );
    }

    #[test]
    fn disabled_rules_are_ignored() {
        let disabled = rule(
            "disabled",
            RuleSource::USER_EXPLICIT,
            RuleMatcher::DomainExact(domain("example.com")),
            RouteAction::Direct,
        )
        .with_enabled(false);
        let policy =
            RoutingPolicy::new(vec![disabled], RouteAction::Proxy).expect("policy must be valid");

        assert_eq!(
            policy
                .evaluate(&Destination::domain(domain("example.com")))
                .action,
            RouteAction::Proxy
        );
    }

    #[test]
    fn duplicate_rule_ids_are_rejected() {
        let first = rule(
            "duplicate",
            RuleSource::USER_EXPLICIT,
            RuleMatcher::DomainExact(domain("one.example")),
            RouteAction::Direct,
        );
        let second = rule(
            "duplicate",
            RuleSource::REGIONAL,
            RuleMatcher::DomainExact(domain("two.example")),
            RouteAction::Proxy,
        );

        assert_eq!(
            RoutingPolicy::new(vec![first, second], RouteAction::Block).err(),
            Some(PolicyError::DuplicateRuleId("duplicate".to_owned()))
        );
    }

    #[test]
    fn longest_ip_prefix_wins_within_the_same_source() {
        let policy = RoutingPolicy::new(
            vec![
                rule(
                    "broad",
                    RuleSource::USER_EXPLICIT,
                    RuleMatcher::IpNetwork("10.0.0.0/8".parse().expect("valid CIDR")),
                    RouteAction::Direct,
                ),
                rule(
                    "narrow",
                    RuleSource::USER_EXPLICIT,
                    RuleMatcher::IpNetwork("10.10.0.0/16".parse().expect("valid CIDR")),
                    RouteAction::Block,
                ),
            ],
            RouteAction::Proxy,
        )
        .expect("policy must be valid");

        let address = IpAddr::V4(Ipv4Addr::new(10, 10, 4, 2));
        let decision = policy.evaluate(&Destination::ip(address));
        assert_eq!(decision.action, RouteAction::Block);
        assert_eq!(decision.matched_rule.as_deref(), Some("narrow"));
    }

    #[test]
    fn policy_rejects_rule_sets_above_the_resource_limit() {
        let template = rule(
            "bounded",
            RuleSource::USER_EXPLICIT,
            RuleMatcher::DomainExact(domain("example.com")),
            RouteAction::Direct,
        );
        let rules = vec![template; RoutingPolicy::MAX_RULES + 1];

        assert_eq!(
            RoutingPolicy::new(rules, RouteAction::Proxy).err(),
            Some(PolicyError::TooManyRules {
                actual: RoutingPolicy::MAX_RULES + 1,
                maximum: RoutingPolicy::MAX_RULES,
            })
        );
    }

    #[test]
    fn invalid_rule_ids_are_rejected() {
        let result = RoutingRule::new(
            "not a valid id",
            RuleSource::USER_EXPLICIT,
            RuleMatcher::DomainExact(domain("example.com")),
            RouteAction::Direct,
        );
        assert_eq!(result.err(), Some(RuleError::InvalidId));
    }
}
