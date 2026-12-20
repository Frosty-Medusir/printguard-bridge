use std::path::Path;

use tokio::io::AsyncWriteExt;

use crate::error::PrintGuardError;
use crate::upstream::DeliveryRequest;

pub async fn write_to_file_sink(
    printer_name: &str,
    dir: &Path,
    req: &DeliveryRequest<'_>,
) -> Result<(), PrintGuardError> {
    tokio::fs::create_dir_all(dir)
        .await
        .map_err(|e| PrintGuardError::UpstreamDelivery {
            printer: printer_name.to_string(),
            reason: format!("failed to create FileSink dir '{}': {e}", dir.display()),
        })?;

    let safe_id: String = req
        .job_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let safe_ext: String = req
        .file_ext
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let ext = if safe_ext.is_empty() { "bin" } else { &safe_ext };

    let final_path = dir.join(format!("{safe_id}.{ext}"));
    let tmp_path = dir.join(format!(".{safe_id}.{}.tmp", uuid::Uuid::new_v4().simple()));

    let write_res: std::io::Result<()> = async {
        let mut f = tokio::fs::File::create(&tmp_path).await?;
        f.write_all(req.payload).await?;
        f.sync_data().await?;
        drop(f);
        tokio::fs::rename(&tmp_path, &final_path).await?;
        Ok(())
    }
    .await;

    write_res.map_err(|e| PrintGuardError::UpstreamDelivery {
        printer: printer_name.to_string(),
        reason: format!("FileSink write failed: {e}"),
    })
}
