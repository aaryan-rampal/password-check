use inquire::{Password, PasswordDisplayMode};

pub fn prompt_password(label: &str) -> Result<String, String> {
    Password::new(label)
        .with_display_mode(PasswordDisplayMode::Masked)
        .prompt()
        .map_err(|error| error.to_string())
}
