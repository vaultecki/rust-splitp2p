//! Text rules of section 5.6. Received text is only checked, never changed.

const MAX_FILE_NAME: usize = 255;

fn has_valid_edges_and_length(text: &str, max: usize) -> bool {
    text.trim().len() == text.len() && (1..=max).contains(&text.chars().count())
}

/// 1 to `max` characters, no control characters, no surrounding white space.
pub(crate) fn is_line(text: &str, max: usize) -> bool {
    has_valid_edges_and_length(text, max) && !text.chars().any(char::is_control)
}

/// Like [`is_line`], but `\n` is allowed inside.
pub(crate) fn is_multiline(text: &str, max: usize) -> bool {
    has_valid_edges_and_length(text, max) && !text.chars().any(|c| c.is_control() && c != '\n')
}

/// Prepares local input for signing.
pub fn clean(text: &str) -> String {
    text.replace("\r\n", "\n").trim().to_owned()
}

/// Prepares the name of a local file. The name is for display only.
pub fn clean_file_name(name: &str) -> String {
    let visible: String = name.chars().filter(|c| !c.is_control()).collect();
    let cut: String = visible.trim().chars().take(MAX_FILE_NAME).collect();
    match cut.trim_end() {
        "" => "Anhang".to_owned(),
        name => name.to_owned(),
    }
}
