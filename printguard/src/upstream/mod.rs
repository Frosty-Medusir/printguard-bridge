pub mod file_sink;
pub mod ipp_client;
pub mod raw_tcp;

use crate::config::UpstreamPrinterConfig;
use crate::error::PrintGuardError;

#[derive(Debug, Clone)]
pub struct DeliveryRequest<'a> {
    pub job_id: &'a str,
    pub doc_title: &'a str,
    pub user_name: &'a str,
    pub file_ext: &'a str,
    pub payload: &'a [u8],
}

pub async fn deliver_to_printer(
    printer_name: &str,
    cfg: &UpstreamPrinterConfig,
    req: &DeliveryRequest<'_>,
) -> Result<(), PrintGuardError> {
    match cfg {
        UpstreamPrinterConfig::RawTcp {
            host,
            port,
            timeout_secs,
        } => raw_tcp::send_raw_tcp(printer_name, host, *port, *timeout_secs, req.payload).await,
        UpstreamPrinterConfig::Ipp { url, timeout_secs } => {
            ipp_client::send_ipp_print_job(printer_name, url, *timeout_secs, req).await
        }
        UpstreamPrinterConfig::FileSink { dir } => {
            file_sink::write_to_file_sink(printer_name, dir, req).await
        }
    }
}
