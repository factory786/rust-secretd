use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;

/// Controls whether `unlock` opens the graphical unlock view automatically.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UnlockGuiMode {
    /// Use the GUI whenever a graphical session is available.
    #[default]
    Always,
    /// Use the GUI only with `--gui` or when standard input is not a terminal.
    Auto,
    /// Never use the GUI automatically; `--gui` still forces it.
    Never,
}

impl UnlockGuiMode {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "always" | "true" | "yes" | "on" => Ok(Self::Always),
            "auto" => Ok(Self::Auto),
            "never" | "false" | "no" | "off" => Ok(Self::Never),
            _ => Err(format!(
                "invalid unlock_gui value '{value}'; expected always, auto, or never"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Config {
    unlock_gui: UnlockGuiMode,
}

pub fn config_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("SECRETD_CONFIG") {
        return Some(PathBuf::from(path));
    }
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME") {
        return Some(PathBuf::from(dir).join("secretd").join("config"));
    }
    std::env::var_os("HOME").map(|home| {
        PathBuf::from(home)
            .join(".config")
            .join("secretd")
            .join("config")
    })
}

/// Resolve the effective unlock GUI mode.
///
/// `SECRETD_UNLOCK_GUI` overrides the config file. A missing config file uses
/// the default (`always`).
pub fn unlock_gui_mode() -> Result<UnlockGuiMode, String> {
    if let Some(value) = std::env::var_os("SECRETD_UNLOCK_GUI") {
        return UnlockGuiMode::parse(&value.to_string_lossy())
            .map_err(|error| format!("SECRETD_UNLOCK_GUI: {error}"));
    }
    let Some(path) = config_path() else {
        return Ok(UnlockGuiMode::default());
    };
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(UnlockGuiMode::default()),
        Err(error) => return Err(format!("failed to read config {}: {error}", path.display())),
    };
    parse_config(&text)
        .map(|config| config.unlock_gui)
        .map_err(|error| format!("{}: {error}", path.display()))
}

fn parse_config(text: &str) -> Result<Config, String> {
    let mut config = Config::default();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("line {}: expected key = value", index + 1));
        };
        let value = value.trim().trim_matches(['"', '\'']);
        match key.trim() {
            "unlock_gui" | "unlock-gui" => config.unlock_gui = UnlockGuiMode::parse(value)?,
            _ => {}
        }
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_mode_is_always() {
        assert_eq!(UnlockGuiMode::default(), UnlockGuiMode::Always);
    }

    #[test]
    fn parses_modes_and_ignores_unknown_keys() {
        let config = parse_config(
            "# secretd config\n\
             unlock_gui = \"auto\"\n\
             future_option = true\n",
        )
        .unwrap();
        assert_eq!(config.unlock_gui, UnlockGuiMode::Auto);

        let config = parse_config("unlock-gui = never\n").unwrap();
        assert_eq!(config.unlock_gui, UnlockGuiMode::Never);

        let config = parse_config("unlock_gui = true\n").unwrap();
        assert_eq!(config.unlock_gui, UnlockGuiMode::Always);
    }

    #[test]
    fn rejects_invalid_mode() {
        assert!(parse_config("unlock_gui = sometimes\n").is_err());
        assert!(UnlockGuiMode::parse("").is_err());
    }
}
