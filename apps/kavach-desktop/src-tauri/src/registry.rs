//! Which project directories the desktop app knows about.
//!
//! This is a convenience list only — it holds paths, never keys or secrets, and
//! losing it costs the user nothing but re-adding their projects.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Registry {
    #[serde(default)]
    pub projects: Vec<String>,
}

fn registry_path() -> Option<PathBuf> {
    dirs::config_dir().map(|d| d.join("kavach").join("projects.json"))
}

impl Registry {
    pub fn load() -> Registry {
        let Some(path) = registry_path() else {
            return Registry::default();
        };
        std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> Result<(), String> {
        let path = registry_path().ok_or("could not determine a config directory")?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(&path, bytes).map_err(|e| e.to_string())
    }

    pub fn add(&mut self, project: &Path) {
        let s = project.display().to_string();
        if !self.projects.contains(&s) {
            self.projects.push(s);
        }
    }

    pub fn remove(&mut self, project: &Path) {
        let s = project.display().to_string();
        self.projects.retain(|p| p != &s);
    }
}
