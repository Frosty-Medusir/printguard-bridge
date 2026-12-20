use std::path::{Component, Path, PathBuf};

use chrono::Utc;
use tokio::io::AsyncWriteExt;

use crate::error::PrintGuardError;

#[derive(Clone)]
pub struct ArchiveStore {
    root: PathBuf,
}

impl ArchiveStore {
    pub fn new(root: PathBuf) -> Result<Self, PrintGuardError> {
        std::fs::create_dir_all(&root)?;
        let canonical = std::fs::canonicalize(&root)?;
        Ok(Self { root: canonical })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Atomically writes `<root>/YYYY/MM/DD/<job_id>.<kind>.<ext>` via `.tmp` + rename.
    /// Returns the relative path `YYYY/MM/DD/<job_id>.<kind>.<ext>`.
    pub async fn write_artifact(
        &self,
        job_id: &str,
        kind: &str,
        ext: &str,
        bytes: &[u8],
    ) -> Result<String, PrintGuardError> {
        let safe_job_id = sanitize_component(job_id);
        let safe_kind = sanitize_component(kind);
        let safe_ext = sanitize_component(ext);
        let date_dir = Utc::now().format("%Y/%m/%d").to_string();
        let rel_path = format!("{date_dir}/{safe_job_id}.{safe_kind}.{safe_ext}");

        let target_dir = self.root.join(&date_dir);
        tokio::fs::create_dir_all(&target_dir).await?;

        let final_path = self.root.join(&rel_path);
        let tmp_name = format!(
            ".{safe_job_id}.{safe_kind}.{}.tmp",
            uuid::Uuid::new_v4().simple()
        );
        let tmp_path = target_dir.join(tmp_name);

        let mut file = tokio::fs::File::create(&tmp_path).await?;
        file.write_all(bytes).await?;
        file.sync_data().await?;
        drop(file);

        tokio::fs::rename(&tmp_path, &final_path).await?;
        Ok(rel_path)
    }

    /// Reads an archived file after validating that its canonical path stays strictly inside `self.root`.
    pub async fn read_artifact(&self, stored_rel_path: &str) -> Result<Vec<u8>, PrintGuardError> {
        let rel = Path::new(stored_rel_path);
        if rel.is_absolute() {
            return Err(PrintGuardError::Forbidden(
                "absolute archive path rejected".to_string(),
            ));
        }
        for comp in rel.components() {
            if matches!(
                comp,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            ) {
                return Err(PrintGuardError::Forbidden(
                    "path traversal rejected".to_string(),
                ));
            }
        }

        let candidate = self.root.join(rel);
        let canonical = tokio::fs::canonicalize(&candidate).await.map_err(|_| {
            PrintGuardError::NotFound(format!("archive file not found: {stored_rel_path}"))
        })?;

        if !canonical.starts_with(&self.root) {
            return Err(PrintGuardError::Forbidden(
                "archive path escapes root directory".to_string(),
            ));
        }

        let data = tokio::fs::read(&canonical).await?;
        Ok(data)
    }
}

fn sanitize_component(input: &str) -> String {
    let clean: String = input
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(64)
        .collect();
    if clean.is_empty() {
        "artifact".to_string()
    } else {
        clean
    }
}
