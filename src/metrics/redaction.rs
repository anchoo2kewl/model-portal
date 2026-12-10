// Keep structure, remove quoted values and common credential, address, and identifier forms.
pub fn redact(input: &str) -> String {
    let input: String = input.chars().take(4096).collect();
    let mut output = String::new();
    for line in input.lines().take(12) {
        let lower = line.to_lowercase();
        if [
            "authorization",
            "bearer ",
            "api_key",
            "api key",
            "password",
            "secret",
            "credential",
            "private key",
            "access_token",
            "token=",
            "token:",
            "pin:",
        ]
        .iter()
        .any(|word| lower.contains(word))
        {
            output.push_str("[sensitive line removed]\n");
            continue;
        }
        let mut quoted = None;
        let mut escaped = false;
        for token in line.split_whitespace() {
            if output.len() >= 1_000 {
                break;
            }
            let mut clean = String::new();
            let mut previous = None;
            for (index, character) in token.char_indices() {
                if let Some(delimiter) = quoted {
                    if escaped {
                        escaped = false;
                    } else if character == '\\' {
                        escaped = true;
                    } else if character == delimiter {
                        quoted = None;
                    }
                } else if matches!(character, '\'' | '"' | '`')
                    && !(character == '\''
                        && previous.is_some_and(char::is_alphanumeric)
                        && ["s", "t", "re", "ve", "d", "ll", "m"].iter().any(|suffix| {
                            suffix.eq_ignore_ascii_case(
                                token[index + 1..].trim_end_matches(['.', ',', '?', '!', ';', ':']),
                            )
                        }))
                {
                    quoted = Some(character);
                    clean.push_str("[value]");
                } else {
                    clean.push(character);
                }
                previous = Some(character);
            }
            if clean.contains('@')
                || clean.contains("://")
                || clean.contains('/')
                || clean.contains('\\')
                || clean.len() > 40
                || clean.chars().filter(char::is_ascii_alphanumeric).count() >= 24
                || clean.chars().filter(char::is_ascii_digit).count() >= 4
                || ["ai_", "sk-", "ghp_", "github_pat_", "AKIA", "eyJ"]
                    .iter()
                    .any(|prefix| clean.contains(prefix))
            {
                clean = "[value]".into();
            }
            if !clean.is_empty() {
                output.push_str(&clean);
                output.push(' ');
            }
        }
        output.push('\n');
        if output.len() >= 1_000 {
            break;
        }
    }
    let mut output = output.trim().to_owned();
    while output.len() > 1_024 {
        output.pop();
    }
    output
}
