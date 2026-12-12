use std::collections::HashSet;

use url::Url;

const TRACKER_DOMAINS: &[&str] = &[
    "adnxs.com",
    "amplitude.com",
    "connect.facebook.net",
    "doubleclick.net",
    "facebook.net",
    "google-analytics.com",
    "googletagmanager.com",
    "hotjar.com",
    "scorecardresearch.com",
    "segment.io",
];

const PROTECTED_BRANDS: &[&str] = &[
    "amazon",
    "apple",
    "bankofamerica",
    "facebook",
    "github",
    "google",
    "microsoft",
    "paypal",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockReason {
    Tracker,
    SuspectedPhishing,
    KnownPhishing,
}

impl std::fmt::Display for BlockReason {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tracker => formatter.write_str("известный трекер"),
            Self::SuspectedPhishing => formatter.write_str("подозрение на подмену домена"),
            Self::KnownPhishing => formatter.write_str("ресурс из списка фишинговых сайтов"),
        }
    }
}

pub struct ProtectionPolicy {
    known_phishing_domains: HashSet<String>,
}

impl ProtectionPolicy {
    pub fn new() -> Self {
        Self {
            known_phishing_domains: HashSet::new(),
        }
    }

    pub fn replace_phishing_domains<I, S>(&mut self, domains: I) -> Result<(), SecurityError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut validated = HashSet::new();
        for domain in domains {
            validated.insert(normalize_domain(domain.as_ref())?);
        }
        self.known_phishing_domains = validated;
        Ok(())
    }

    pub fn check_navigation(&self, url: &Url) -> Option<BlockReason> {
        if !matches!(url.scheme(), "http" | "https") {
            return None;
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Some(BlockReason::SuspectedPhishing);
        }
        let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
        if TRACKER_DOMAINS
            .iter()
            .any(|rule| matches_domain(&host, rule))
        {
            return Some(BlockReason::Tracker);
        }
        if self
            .known_phishing_domains
            .iter()
            .any(|rule| matches_domain(&host, rule))
        {
            return Some(BlockReason::KnownPhishing);
        }
        looks_like_brand_impersonation(&host).then_some(BlockReason::SuspectedPhishing)
    }
}

impl Default for ProtectionPolicy {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecurityError {
    InvalidDomain,
}

impl std::fmt::Display for SecurityError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("domain must be a valid hostname")
    }
}

impl std::error::Error for SecurityError {}

fn normalize_domain(input: &str) -> Result<String, SecurityError> {
    let url = Url::parse(&format!("https://{input}")).map_err(|_| SecurityError::InvalidDomain)?;
    if url.host_str().is_none()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || url.port().is_some()
    {
        return Err(SecurityError::InvalidDomain);
    }
    Ok(url
        .host_str()
        .ok_or(SecurityError::InvalidDomain)?
        .trim_end_matches('.')
        .to_ascii_lowercase())
}

fn matches_domain(host: &str, rule: &str) -> bool {
    host == rule
        || host
            .strip_suffix(rule)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn looks_like_brand_impersonation(host: &str) -> bool {
    let official_domains = [
        "amazon.com",
        "apple.com",
        "bankofamerica.com",
        "facebook.com",
        "github.com",
        "google.com",
        "microsoft.com",
        "paypal.com",
    ];
    if official_domains
        .iter()
        .any(|domain| host == *domain || host.ends_with(&format!(".{domain}")))
    {
        return false;
    }

    let labels: Vec<_> = host.split('.').collect();
    PROTECTED_BRANDS.iter().any(|brand| {
        labels.iter().any(|label| {
            let normalized = normalize_confusables(label);
            normalized == *brand
                || normalized.starts_with(&format!("{brand}-"))
                || normalized.ends_with(&format!("-{brand}"))
                || normalized.contains(&format!("-{brand}-"))
                || edit_distance_at_most_one(&normalized, brand)
        })
    })
}

fn normalize_confusables(label: &str) -> String {
    label
        .to_ascii_lowercase()
        .replace("rn", "m")
        .chars()
        .map(|character| match character {
            '0' => 'o',
            '1' => 'l',
            '3' => 'e',
            '5' => 's',
            _ => character,
        })
        .collect()
}

fn edit_distance_at_most_one(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    let left: Vec<_> = left.chars().collect();
    let right: Vec<_> = right.chars().collect();
    if left.len().abs_diff(right.len()) > 1 {
        return false;
    }
    let mut edits = 0;
    let (mut i, mut j) = (0, 0);
    while i < left.len() && j < right.len() {
        if left[i] == right[j] {
            i += 1;
            j += 1;
            continue;
        }
        edits += 1;
        if edits > 1 {
            return false;
        }
        if left.len() > right.len() {
            i += 1;
        } else if right.len() > left.len() {
            j += 1;
        } else {
            i += 1;
            j += 1;
        }
    }
    edits + usize::from(i < left.len() || j < right.len()) <= 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(value: &str) -> Url {
        Url::parse(value).unwrap()
    }

    #[test]
    fn tracker_rules_match_exact_and_subdomains_only() {
        let policy = ProtectionPolicy::new();
        assert_eq!(
            policy.check_navigation(&url("https://cdn.doubleclick.net/ads")),
            Some(BlockReason::Tracker)
        );
        assert_eq!(
            policy.check_navigation(&url("https://notdoubleclick.net")),
            None
        );
        assert_eq!(policy.check_navigation(&url("https://example.com")), None);
    }

    #[test]
    fn phishing_domains_are_normalized_and_match_subdomains() {
        let mut policy = ProtectionPolicy::new();
        policy
            .replace_phishing_domains(["phish.example.test"])
            .unwrap();
        assert_eq!(
            policy.check_navigation(&url("https://login.phish.example.test")),
            Some(BlockReason::KnownPhishing)
        );
        assert_eq!(
            policy.check_navigation(&url("https://notphish.example.test")),
            None
        );
        assert!(
            policy
                .replace_phishing_domains(["https://not-a-domain/path"])
                .is_err()
        );
    }

    #[test]
    fn suspicious_brand_lookalikes_are_blocked_but_official_subdomains_are_allowed() {
        let policy = ProtectionPolicy::new();
        assert_eq!(
            policy.check_navigation(&url("https://trusted.example@attacker.example")),
            Some(BlockReason::SuspectedPhishing)
        );
        assert_eq!(
            policy.check_navigation(&url("https://paypal-login.example")),
            Some(BlockReason::SuspectedPhishing)
        );
        assert_eq!(
            policy.check_navigation(&url("https://paypai.example")),
            Some(BlockReason::SuspectedPhishing)
        );
        assert_eq!(
            policy.check_navigation(&url("https://accounts.google.com")),
            None
        );
    }
}
