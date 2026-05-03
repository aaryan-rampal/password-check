use std::collections::HashMap;
use std::fmt::{self, Display, Formatter};

use chrono::Utc;
use thiserror::Error;
use zxcvbn::zxcvbn;

use crate::bitwarden::{Item, Vault};

#[derive(Debug, Error)]
pub enum AnalyzeError {
    #[error("weak score must be between 0 and 4")]
    InvalidWeakScore,
}

#[derive(Debug)]
pub struct Report {
    show_passwords: bool,
    total_items: usize,
    login_items: usize,
    missing_passwords: Vec<ItemLabel>,
    reused_passwords: Vec<ReusedPasswordGroup>,
    weak_passwords: Vec<WeakPassword>,
    old_passwords: Vec<OldPassword>,
}

#[derive(Clone, Debug)]
struct ItemLabel {
    name: String,
    username: Option<String>,
    domain: Option<String>,
}

#[derive(Debug)]
struct ReusedPasswordGroup {
    password: Option<String>,
    labels: Vec<ItemLabel>,
}

#[derive(Debug)]
struct WeakPassword {
    label: ItemLabel,
    password: Option<String>,
    score: u8,
    guesses_log10: f64,
}

#[derive(Debug)]
struct OldPassword {
    label: ItemLabel,
    password: Option<String>,
    days: i64,
    since: String,
}

pub fn analyze_vault(
    vault: &Vault,
    weak_score: u8,
    old_days: i64,
    show_passwords: bool,
) -> Result<Report, AnalyzeError> {
    if weak_score > 4 {
        return Err(AnalyzeError::InvalidWeakScore);
    }

    let mut passwords: HashMap<String, Vec<ItemLabel>> = HashMap::new();
    let mut missing_passwords = Vec::new();
    let mut weak_passwords = Vec::new();
    let mut old_passwords = Vec::new();
    let now = Utc::now();

    for item in active_login_items(vault) {
        let Some(login) = &item.login else {
            continue;
        };
        let label = label_for(item);
        let Some(password) = non_empty(login.password.as_deref()) else {
            missing_passwords.push(label);
            continue;
        };

        passwords
            .entry(password.to_string())
            .or_default()
            .push(label.clone());
        if let Some(weak) = weak_result(item, password, weak_score, show_passwords) {
            weak_passwords.push(weak);
        }
        if let Some(old) = old_result(item, password, old_days, now, show_passwords) {
            old_passwords.push(old);
        }
    }

    let mut reused_passwords = reused_groups(passwords, show_passwords);
    reused_passwords.sort_by_key(|group| std::cmp::Reverse(group.labels.len()));
    weak_passwords.sort_by_key(|weak| (weak.score, weak.label.name.clone()));
    old_passwords.sort_by_key(|old| std::cmp::Reverse(old.days));

    Ok(Report {
        show_passwords,
        total_items: vault.items.len(),
        login_items: active_login_items(vault).count(),
        missing_passwords,
        reused_passwords,
        weak_passwords,
        old_passwords,
    })
}

fn active_login_items(vault: &Vault) -> impl Iterator<Item = &Item> {
    vault
        .items
        .iter()
        .filter(|item| item.deleted_date.is_none() && item.item_type == 1)
}

fn reused_groups(
    passwords: HashMap<String, Vec<ItemLabel>>,
    show_passwords: bool,
) -> Vec<ReusedPasswordGroup> {
    passwords
        .into_iter()
        .filter(|(_, labels)| labels.len() > 1)
        .map(|(password, labels)| ReusedPasswordGroup {
            password: show_passwords.then_some(password),
            labels,
        })
        .collect()
}

fn weak_result(
    item: &Item,
    password: &str,
    weak_score: u8,
    show_passwords: bool,
) -> Option<WeakPassword> {
    let label = label_for(item);
    let inputs = zxcvbn_inputs(item);
    let refs = inputs.iter().map(String::as_str).collect::<Vec<_>>();
    let entropy = zxcvbn(password, &refs);
    let score = u8::from(entropy.score());

    (score <= weak_score).then_some(WeakPassword {
        label,
        password: visible_password(show_passwords, password),
        score,
        guesses_log10: entropy.guesses_log10(),
    })
}

fn old_result(
    item: &Item,
    password: &str,
    old_days: i64,
    now: chrono::DateTime<Utc>,
    show_passwords: bool,
) -> Option<OldPassword> {
    let newest_history_date = item
        .password_history
        .iter()
        .filter_map(|history| history.last_used_date)
        .max()?;
    let days = now.signed_duration_since(newest_history_date).num_days();

    (days >= old_days).then_some(OldPassword {
        label: label_for(item),
        password: visible_password(show_passwords, password),
        days,
        since: newest_history_date.date_naive().to_string(),
    })
}

fn zxcvbn_inputs(item: &Item) -> Vec<String> {
    let mut inputs = vec![item.name.clone()];
    if let Some(login) = &item.login {
        if let Some(username) = non_empty(login.username.as_deref()) {
            inputs.push(username.to_string());
        }
        inputs.extend(login.uris.iter().filter_map(|uri| uri.uri.clone()));
    }
    inputs
}

fn visible_password(show_passwords: bool, password: &str) -> Option<String> {
    show_passwords.then(|| password.to_string())
}

fn label_for(item: &Item) -> ItemLabel {
    let login = item.login.as_ref();
    ItemLabel {
        name: item.name.clone(),
        username: login.and_then(|login| non_empty(login.username.as_deref()).map(str::to_string)),
        domain: login.and_then(first_domain),
    }
}

fn first_domain(login: &crate::bitwarden::Login) -> Option<String> {
    login
        .uris
        .iter()
        .filter_map(|uri| uri.uri.as_deref())
        .find_map(domain_from_uri)
}

fn domain_from_uri(uri: &str) -> Option<String> {
    let without_scheme = uri.split_once("://").map_or(uri, |(_, rest)| rest);
    non_empty(without_scheme.split('/').next()).map(str::to_string)
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.and_then(|value| {
        let trimmed = value.trim();
        (!trimmed.is_empty()).then_some(trimmed)
    })
}

impl Display for Report {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        writeln!(formatter, "{:=<72}", "")?;
        writeln!(formatter, "Summary")?;
        writeln!(formatter, "  {:<30} {}", "total items", self.total_items)?;
        writeln!(
            formatter,
            "  {:<30} {}",
            "active login items", self.login_items
        )?;
        writeln!(
            formatter,
            "  {:<30} {}",
            "reused password groups",
            self.reused_passwords.len()
        )?;
        writeln!(
            formatter,
            "  {:<30} {}",
            "weak passwords",
            self.weak_passwords.len()
        )?;
        writeln!(
            formatter,
            "  {:<30} {}",
            "old password-history signals",
            self.old_passwords.len()
        )?;
        writeln!(
            formatter,
            "  {:<30} {}",
            "missing login passwords",
            self.missing_passwords.len()
        )?;
        writeln!(
            formatter,
            "  {:<30} {}",
            "password values",
            if self.show_passwords {
                "visible"
            } else {
                "redacted; rerun with --show-passwords"
            }
        )?;

        write_reused(formatter, &self.reused_passwords)?;
        write_weak(formatter, &self.weak_passwords, self.show_passwords)?;
        write_old(formatter, &self.old_passwords, self.show_passwords)?;
        write_missing(formatter, &self.missing_passwords)
    }
}

fn write_reused(formatter: &mut Formatter<'_>, groups: &[ReusedPasswordGroup]) -> fmt::Result {
    section(formatter, "Reused Passwords", groups.len())?;
    for (index, group) in groups.iter().enumerate() {
        write!(
            formatter,
            "{:>2}. {:>2} items",
            index + 1,
            group.labels.len()
        )?;
        if let Some(password) = &group.password {
            write!(formatter, " | password: {password}")?;
        }
        writeln!(formatter)?;
        for label in &group.labels {
            writeln!(formatter, "    - {label}")?;
        }
    }
    Ok(())
}

fn write_weak(
    formatter: &mut Formatter<'_>,
    weak_passwords: &[WeakPassword],
    show_passwords: bool,
) -> fmt::Result {
    section(formatter, "Weak Passwords", weak_passwords.len())?;
    if weak_passwords.is_empty() {
        return Ok(());
    }

    if show_passwords {
        writeln!(
            formatter,
            "{:<5} {:<10} {:<28} Item",
            "Score", "Log10", "Password"
        )?;
        for weak in weak_passwords {
            writeln!(
                formatter,
                "{:<5} {:<10.2} {:<28} {}",
                weak.score,
                weak.guesses_log10,
                weak.password.as_deref().unwrap_or(""),
                weak.label
            )?;
        }
        return Ok(());
    }

    writeln!(formatter, "{:<5} {:<10} Item", "Score", "Log10")?;
    for weak in weak_passwords {
        writeln!(
            formatter,
            "{:<5} {:<10.2} {}",
            weak.score, weak.guesses_log10, weak.label
        )?;
    }
    Ok(())
}

fn write_old(
    formatter: &mut Formatter<'_>,
    old_passwords: &[OldPassword],
    show_passwords: bool,
) -> fmt::Result {
    section(
        formatter,
        "Old Password-History Signals",
        old_passwords.len(),
    )?;
    if old_passwords.is_empty() {
        return Ok(());
    }

    if show_passwords {
        writeln!(
            formatter,
            "{:<8} {:<12} {:<28} Item",
            "Days", "Since", "Password"
        )?;
        for old in old_passwords {
            writeln!(
                formatter,
                "{:<8} {:<12} {:<28} {}",
                old.days,
                old.since,
                old.password.as_deref().unwrap_or(""),
                old.label
            )?;
        }
        return Ok(());
    }

    writeln!(formatter, "{:<8} {:<12} Item", "Days", "Since")?;
    for old in old_passwords {
        writeln!(formatter, "{:<8} {:<12} {}", old.days, old.since, old.label)?;
    }
    Ok(())
}

fn write_missing(formatter: &mut Formatter<'_>, missing: &[ItemLabel]) -> fmt::Result {
    section(formatter, "Missing Login Passwords", missing.len())?;
    for label in missing {
        writeln!(formatter, "- {label}")?;
    }
    Ok(())
}

fn section(formatter: &mut Formatter<'_>, title: &str, count: usize) -> fmt::Result {
    writeln!(formatter, "\n{title} ({count})")?;
    writeln!(formatter, "{:-<72}", "")
}

impl Display for ItemLabel {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.name)?;
        if let Some(username) = &self.username {
            write!(formatter, " ({username})")?;
        }
        if let Some(domain) = &self.domain {
            write!(formatter, " [{domain}]")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;
    use crate::bitwarden::{Login, LoginUri, PasswordHistory};

    #[test]
    fn reports_reused_weak_and_old_passwords() {
        let report = analyze_vault(&sample_vault(), 2, 365, false).unwrap();

        assert_eq!(report.reused_passwords.len(), 1);
        assert_eq!(report.reused_passwords[0].labels.len(), 2);
        assert!(!report.weak_passwords.is_empty());
        assert_eq!(report.old_passwords.len(), 1);
    }

    #[test]
    fn redacts_passwords_by_default() {
        let report = analyze_vault(&sample_vault(), 2, 365, false).unwrap();
        let output = report.to_string();

        assert!(!output.contains("password: password"));
        assert!(!output.contains("Tr0ub4dor&3"));
        assert!(output.contains("redacted; rerun with --show-passwords"));
    }

    #[test]
    fn shows_passwords_when_requested() {
        let report = analyze_vault(&sample_vault(), 2, 365, true).unwrap();
        let output = report.to_string();

        assert!(output.contains("password: password"));
        assert!(output.contains("Tr0ub4dor&3"));
        assert!(output.contains("password values"));
        assert!(output.contains("visible"));
    }

    fn sample_vault() -> Vault {
        Vault {
            items: vec![
                login_item(
                    "Gmail",
                    "a@example.com",
                    "password",
                    "https://mail.google.com",
                ),
                login_item("Bank", "aaryan", "password", "https://bank.example"),
                Item {
                    item_type: 1,
                    name: "Old".to_string(),
                    login: Some(Login {
                        username: Some("old@example.com".to_string()),
                        password: Some("Tr0ub4dor&3".to_string()),
                        uris: vec![],
                    }),
                    password_history: vec![PasswordHistory {
                        last_used_date: Some(Utc.with_ymd_and_hms(2020, 1, 1, 0, 0, 0).unwrap()),
                    }],
                    deleted_date: None,
                },
            ],
        }
    }

    fn login_item(name: &str, username: &str, password: &str, uri: &str) -> Item {
        Item {
            item_type: 1,
            name: name.to_string(),
            login: Some(Login {
                username: Some(username.to_string()),
                password: Some(password.to_string()),
                uris: vec![LoginUri {
                    uri: Some(uri.to_string()),
                }],
            }),
            password_history: vec![],
            deleted_date: None,
        }
    }
}
