//! Email canonicalisation (§15.4.10).

use crate::config::MobileConfig;

/// The canonicalisation scheme of a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Service,
    DotInsensitive,
    PlusAlias,
    Default,
}

const DOT_INSENSITIVE: &[&str] = &["gmail.com", "googlemail.com", "google.com"];
const PLUS_ALIAS: &[&str] = &[
    "hotmail.com",
    "hotmail.co.uk",
    "hotmail.fr",
    "outlook.com",
    "yandex.ru",
    "mail.ru",
];

/// The scheme chosen from the lower-cased domain.
pub fn scheme_for(domain: &str, cfg: &MobileConfig) -> Scheme {
    let d = domain.to_lowercase();
    if cfg.is_service_domain(&d) {
        Scheme::Service
    } else if DOT_INSENSITIVE.contains(&d.as_str()) {
        Scheme::DotInsensitive
    } else if PLUS_ALIAS.contains(&d.as_str()) {
        Scheme::PlusAlias
    } else {
        Scheme::Default
    }
}

/// Canonicalise an address so that equivalent spellings compare equal.
pub fn canonicalize_email(email: &str, cfg: &MobileConfig) -> String {
    let email = email.trim();
    let Some((local, domain)) = email.rsplit_once('@') else {
        return email.to_lowercase();
    };
    let domain = domain.to_lowercase();
    let drop_plus = |l: &str| l.split_once('+').map(|(a, _)| a).unwrap_or(l).to_string();
    let local = match scheme_for(&domain, cfg) {
        Scheme::Service => drop_plus(local)
            .chars()
            .filter(|c| !matches!(c, '.' | '-' | '_'))
            .collect::<String>()
            .to_lowercase(),
        Scheme::DotInsensitive => drop_plus(local).replace('.', "").to_lowercase(),
        Scheme::PlusAlias => drop_plus(local).to_lowercase(),
        Scheme::Default => local.to_lowercase(),
    };
    format!("{local}@{domain}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalisation() {
        let c = MobileConfig {
            service_mail_domains: vec!["service.example".into()],
            ..Default::default()
        };
        assert_eq!(
            canonicalize_email("J.o-h_n+tag@Service.Example", &c),
            "john@service.example"
        );
        assert_eq!(
            canonicalize_email("J.o.hn+x@GMail.com", &c),
            "john@gmail.com"
        );
        assert_eq!(
            canonicalize_email("J.o+x@outlook.com", &c),
            "j.o@outlook.com"
        );
        assert_eq!(canonicalize_email("J.o+x@Other.org", &c), "j.o+x@other.org");
    }
}
