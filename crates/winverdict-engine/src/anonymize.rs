//! Removes personal identifiers from a report before it leaves the machine.

use serde_json::Value;
use winverdict_core::AuditReport;

const USER: &str = "<USER>";
const COMPUTER: &str = "<COMPUTER>";
const SID: &str = "<SID>";

/// Fields holding enum values, rule keys or time stamps. They never contain personal data, and
/// changing them would make the report unreadable if somebody is called, say, "storage".
const STRUCTURAL_KEYS: [&str; 16] = [
    "schema_version",
    "app_version",
    "captured_at",
    "rule_id",
    "variant",
    "domain",
    "severity",
    "status",
    "verdict_band",
    "required_privilege",
    "source",
    "kind",
    "timestamp",
    "latest_timestamp",
    "last_boot_time",
    "settings_deeplink",
];

/// Returns a copy without user name, computer name, profile folder names and account SIDs.
///
/// An error means the report could not be processed; callers must not fall back to the original.
pub(crate) fn anonymized(report: &AuditReport) -> Result<AuditReport, serde_json::Error> {
    let system = &report.snapshot.system;
    let redactor = Redactor {
        user: identifier(&system.username),
        computer: identifier(&system.computer_name),
    };
    let mut value = serde_json::to_value(report)?;
    redactor.walk(&mut value);
    let mut out: AuditReport = serde_json::from_value(value)?;
    out.snapshot.system.username = USER.to_string();
    out.snapshot.system.computer_name = COMPUTER.to_string();
    Ok(out)
}

fn identifier(name: &str) -> Option<Vec<char>> {
    let name = name.trim();
    (!name.is_empty() && name != "Unknown").then(|| lower(name))
}

/// One lower-case character per input character, so that positions stay comparable.
fn lower(text: &str) -> Vec<char> {
    text.chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}

struct Redactor {
    user: Option<Vec<char>>,
    computer: Option<Vec<char>>,
}

impl Redactor {
    fn walk(&self, value: &mut Value) {
        match value {
            Value::String(text) => *text = self.redact(text),
            Value::Array(items) => items.iter_mut().for_each(|v| self.walk(v)),
            Value::Object(map) => map
                .iter_mut()
                .filter(|(key, _)| !STRUCTURAL_KEYS.contains(&key.as_str()))
                .for_each(|(_, v)| self.walk(v)),
            _ => {}
        }
    }

    fn redact(&self, text: &str) -> String {
        let mut out = replace_profile_folders(text);
        out = replace_sids(&out);
        if let Some(user) = &self.user {
            out = replace_word(&out, user, USER);
        }
        if let Some(computer) = &self.computer {
            out = replace_word(&out, computer, COMPUTER);
        }
        out
    }
}

/// Case-insensitive replacement of whole words, so user "al" does not change "Balanced".
fn replace_word(text: &str, word: &[char], replacement: &str) -> String {
    let original: Vec<char> = text.chars().collect();
    let folded = lower(text);
    let is_boundary = |c: Option<&char>| c.is_none_or(|c| !c.is_alphanumeric());
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < original.len() {
        let end = i + word.len();
        let matches = folded.get(i..end) == Some(word)
            && is_boundary(i.checked_sub(1).and_then(|p| folded.get(p)))
            && is_boundary(folded.get(end));
        if matches {
            out.push_str(replacement);
            i = end;
        } else {
            out.push(original[i]);
            i += 1;
        }
    }
    out
}

/// Replaces the folder after `\Users\`. It can differ from the user name, for example as an 8.3
/// short name, after an account was renamed, or if the path belongs to another account.
fn replace_profile_folders(text: &str) -> String {
    const SHARED: [&str; 4] = ["public", "default", "default user", "all users"];
    let is_separator = |c: char| c == '\\' || c == '/';
    let folded = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut from = 0;
    while let Some(found) = folded[from..].find("users") {
        let after = from + found + "users".len();
        let starts_segment = folded[..from + found].ends_with(is_separator);
        from = after;
        let folder_start = after
            + folded[after..]
                .find(|c| !is_separator(c))
                .unwrap_or(folded.len() - after);
        if !starts_segment || folder_start == after {
            continue;
        }
        let folder_end = folded[folder_start..]
            .find(|c: char| is_separator(c) || "\"<>|:*?;,\r\n".contains(c))
            .map_or(folded.len(), |len| folder_start + len);
        if folder_end > folder_start && !SHARED.contains(&&folded[folder_start..folder_end]) {
            out.push_str(&text[copied..folder_start]);
            out.push_str(USER);
            copied = folder_end;
        }
        from = folder_end;
    }
    out.push_str(&text[copied..]);
    out
}

/// Account SIDs, which per-user scheduled tasks carry in their name.
fn replace_sids(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("S-1-5-21-") {
        let len = rest[start + 1..]
            .find(|c: char| !c.is_ascii_digit() && c != '-')
            .map_or(rest.len() - start, |l| l + 1);
        out.push_str(&rest[..start]);
        out.push_str(SID);
        rest = &rest[start + len..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redact(text: &str, user: &str, computer: &str) -> String {
        Redactor {
            user: identifier(user),
            computer: identifier(computer),
        }
        .redact(text)
    }

    #[test]
    fn profile_folders_are_redacted_whatever_the_account_is_called() {
        for (input, expected) in [
            (r"C:\Users\alex\AppData", r"C:\Users\<USER>\AppData"),
            (r"c:\USERS\ALEXDE~1\AppData", r"c:\USERS\<USER>\AppData"),
            (r"C:\Users\Other Person\x.exe", r"C:\Users\<USER>\x.exe"),
            (r"C:\\Users\\alex\\x", r"C:\\Users\\<USER>\\x"),
            ("file:///C:/Users/alex/x", "file:///C:/Users/<USER>/x"),
            (r#""C:\Users\alex" /tray"#, r#""C:\Users\<USER>" /tray"#),
            (r"C:\Users\Public\x", r"C:\Users\Public\x"),
            (r"C:\Users\", r"C:\Users\"),
            ("3 users online", "3 users online"),
            (r"C:\Superusers\a\b", r"C:\Superusers\a\b"),
        ] {
            assert_eq!(redact(input, "someone", "PC-1"), expected);
        }
    }

    #[test]
    fn names_are_matched_as_whole_words_in_any_case() {
        assert_eq!(
            redact("Balanced AL al.exe", "al", ""),
            "Balanced <USER> <USER>.exe"
        );
        assert_eq!(
            redact(r"\\pc-1\share ÉMILE", "émile", "PC-1"),
            r"\\<COMPUTER>\share <USER>"
        );
        assert_eq!(redact("Unknown", "Unknown", "Unknown"), "Unknown");
    }

    #[test]
    fn account_sids_are_redacted() {
        assert_eq!(
            redact("Task-S-1-5-21-111-222-333-1001 (daily)", "x", "y"),
            "Task-<SID> (daily)"
        );
    }
}
