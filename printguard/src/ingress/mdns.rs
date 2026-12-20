use crate::config::AppConfig;

#[cfg(feature = "mdns")]
pub struct MdnsHandle {
    _daemon: mdns_sd::ServiceDaemon,
}

#[cfg(not(feature = "mdns"))]
pub struct MdnsHandle;

#[cfg(feature = "mdns")]
pub fn start_mdns_if_enabled(config: &AppConfig) -> Option<MdnsHandle> {
    if !config.server.enable_mdns {
        return None;
    }
    let daemon = match mdns_sd::ServiceDaemon::new() {
        Ok(d) => d,
        Err(err) => {
            tracing::warn!(error = %err, "failed to initialize mDNS daemon");
            return None;
        }
    };

    let port = config.server.http_bind.port();
    let host_name = "printguard.local.";
    for (queue_name, qcfg) in &config.queues {
        let rp = format!("ipp/print/{queue_name}");
        let properties = [
            ("txtvers", "1"),
            ("qtotal", "1"),
            ("rp", rp.as_str()),
            ("ty", qcfg.display_name.as_str()),
            ("pdl", "application/pdf,application/octet-stream"),
            ("Color", "T"),
            ("Duplex", "T"),
        ];
        match mdns_sd::ServiceInfo::new(
            "_ipp._tcp.local.",
            &qcfg.display_name,
            host_name,
            "",
            port,
            &properties[..],
        ) {
            Ok(info) => {
                if let Err(err) = daemon.register(info.enable_addr_auto()) {
                    tracing::warn!(queue = %queue_name, error = %err, "mDNS registration failed");
                } else {
                    tracing::info!(queue = %queue_name, port = port, "mDNS _ipp._tcp service registered");
                }
            }
            Err(err) => {
                tracing::warn!(queue = %queue_name, error = %err, "mDNS ServiceInfo error");
            }
        }
    }

    Some(MdnsHandle { _daemon: daemon })
}

#[cfg(not(feature = "mdns"))]
pub fn start_mdns_if_enabled(config: &AppConfig) -> Option<MdnsHandle> {
    if config.server.enable_mdns {
        tracing::warn!(
            "server.enable_mdns is true, but printguard was built without `--features mdns`"
        );
    }
    None
}
