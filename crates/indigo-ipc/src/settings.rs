//! Settings and token path management (`%LOCALAPPDATA%\Indigo`).

use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct IndigoSettings {
    #[serde(default)]
    pub rak_net_enabled: bool,
    #[serde(default = "default_true")]
    pub redirect_output: bool,
    #[serde(default)]
    pub auto_attach: bool,
    #[serde(default)]
    pub top_most: bool,
}

fn default_true() -> bool {
    true
}

impl Default for IndigoSettings {
    fn default() -> Self {
        Self {
            rak_net_enabled: false,
            redirect_output: true,
            auto_attach: false,
            top_most: false,
        }
    }
}

pub fn indigo_dir() -> PathBuf {
    if let Ok(appdata) = std::env::var("LOCALAPPDATA")
        && !appdata.is_empty()
    {
        return PathBuf::from(appdata).join("Indigo");
    }
    PathBuf::from("Indigo")
}

pub fn settings_path() -> PathBuf {
    indigo_dir().join("settings.json")
}

pub fn token_path() -> PathBuf {
    indigo_dir().join("port.token")
}

pub fn workspace_dir() -> PathBuf {
    indigo_dir().join("workspace")
}

impl IndigoSettings {
    pub fn load() -> Self {
        let Ok(raw) = fs::read_to_string(settings_path()) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save(&self) -> io::Result<()> {
        fs::create_dir_all(indigo_dir())?;
        let json = serde_json::to_string_pretty(self).map_err(io::Error::other)?;
        fs::write(settings_path(), json)
    }
}
