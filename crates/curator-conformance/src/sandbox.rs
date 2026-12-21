//! Temporary operator home with a config store bound to it.
use curator_shell::{
    agentapi::{AgentApi, ApiOptions},
    config_store::{ConfigPaths, ConfigStore},
};
use curator_wire::agentquery::OutputFormat;
use serde_json::Value;
use std::{collections::BTreeMap, fs, path::Path};
use tempfile::TempDir;

pub struct Sandbox {
    pub temp: TempDir,
    pub store: ConfigStore,
    seeded: BTreeMap<String, Vec<u8>>,
}

pub fn options(dry_run: bool, confirm: bool) -> ApiOptions {
    ApiOptions {
        dry_run,
        confirm,
        format: OutputFormat::Json,
    }
}

pub fn temp_dir() -> Result<TempDir, String> {
    let base = fs::canonicalize(std::env::temp_dir()).map_err(|e| format!("temp dir: {e}"))?;
    tempfile::tempdir_in(base).map_err(|e| format!("temp dir: {e}"))
}

pub fn write_file(root: &Path, rel: &str, bytes: &[u8]) -> Result<(), String> {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    fs::write(&path, bytes).map_err(|e| format!("write {}: {e}", path.display()))
}

impl Sandbox {
    /// `files` maps home-relative paths to JSON documents seeded before the first step.
    pub fn new(files: &BTreeMap<String, Value>) -> Result<Self, String> {
        Self::with_config_path(files, None)
    }

    /// Like [`Sandbox::new`] with an explicit home-relative `--config` path.
    pub fn with_config_path(
        files: &BTreeMap<String, Value>,
        config_path: Option<&str>,
    ) -> Result<Self, String> {
        let temp = temp_dir()?;
        let mut paths = ConfigPaths::new(temp.path(), config_path.map(|p| temp.path().join(p)));
        // The system policy path is an explicit seam; the fixture never touches `/etc`.
        paths.system_config_path = temp.path().join("system.json");
        let mut seeded = BTreeMap::new();
        for (rel, doc) in files {
            let bytes = serde_json::to_vec(doc).map_err(|e| format!("seed {rel}: {e}"))?;
            write_file(temp.path(), rel, &bytes)?;
            seeded.insert(rel.clone(), bytes);
        }
        Ok(Self {
            temp,
            store: ConfigStore::new(paths),
            seeded,
        })
    }

    pub fn api(&self) -> AgentApi {
        AgentApi::new(self.store.clone())
    }

    pub fn seeded(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.seeded
    }

    /// Every seeded file still holds exactly its seeded bytes.
    pub fn seed_intact(&self) -> Result<(), String> {
        for (rel, bytes) in &self.seeded {
            let now = fs::read(self.temp.path().join(rel)).map_err(|e| format!("{rel}: {e}"))?;
            if &now != bytes {
                return Err(format!("{rel} changed"));
            }
        }
        Ok(())
    }
}
