use std::net::IpAddr;

/// Validates an IPv4/IPv6 exact address or CIDR notation (e.g. `10.0.0.0/24`, `192.168.1.5`, `fd00::/64`).
pub fn validate_cidr(cidr: &str) -> Result<(), String> {
    parse_cidr(cidr).map(|_| ())
}

/// Returns true if `ip` belongs to the given IPv4/IPv6 address or CIDR range.
pub fn cidr_matches(ip: IpAddr, cidr: &str) -> bool {
    let Ok((net_ip, prefix_len)) = parse_cidr(cidr) else {
        return false;
    };
    match (ip, net_ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            if prefix_len == 0 {
                return true;
            }
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix_len)).unwrap_or(0);
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            if prefix_len == 0 {
                return true;
            }
            let mask = u128::MAX
                .checked_shl(128 - u32::from(prefix_len))
                .unwrap_or(0);
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        // Normalize IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) against IPv4 CIDRs
        (IpAddr::V6(a), IpAddr::V4(b)) => {
            if let Some(mapped) = a.to_ipv4_mapped() {
                cidr_matches(IpAddr::V4(mapped), &format!("{b}/{prefix_len}"))
            } else {
                false
            }
        }
        (IpAddr::V4(a), IpAddr::V6(b)) => {
            if let Some(mapped) = b.to_ipv4_mapped() {
                let v4_prefix = prefix_len.saturating_sub(96);
                cidr_matches(IpAddr::V4(a), &format!("{mapped}/{v4_prefix}"))
            } else {
                false
            }
        }
    }
}

fn parse_cidr(cidr: &str) -> Result<(IpAddr, u8), String> {
    let trimmed = cidr.trim();
    if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
        let ip: IpAddr = ip_str
            .trim()
            .parse()
            .map_err(|e| format!("invalid IP '{ip_str}': {e}"))?;
        let prefix: u8 = prefix_str
            .trim()
            .parse()
            .map_err(|e| format!("invalid prefix length '{prefix_str}': {e}"))?;
        let max_bits = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_bits {
            return Err(format!(
                "prefix length /{prefix} exceeds max /{max_bits} for {ip}"
            ));
        }
        Ok((ip, prefix))
    } else {
        let ip: IpAddr = trimmed
            .parse()
            .map_err(|e| format!("invalid IP '{trimmed}': {e}"))?;
        let max_bits = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Ok((ip, max_bits))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_and_ipv6_cidr_matching() {
        let ip4: IpAddr = "192.168.10.42".parse().expect("valid ip");
        assert!(cidr_matches(ip4, "192.168.10.0/24"));
        assert!(cidr_matches(ip4, "192.168.10.42/32"));
        assert!(cidr_matches(ip4, "192.168.10.42"));
        assert!(cidr_matches(ip4, "0.0.0.0/0"));
        assert!(!cidr_matches(ip4, "192.168.11.0/24"));

        let ip6: IpAddr = "fd00:1234::abcd".parse().expect("valid ipv6");
        assert!(cidr_matches(ip6, "fd00:1234::/32"));
        assert!(cidr_matches(ip6, "fd00:1234::/64"));
        assert!(cidr_matches(ip6, "::/0"));
        assert!(!cidr_matches(ip6, "fd00:5678::/32"));

        assert!(validate_cidr("10.0.0.0/33").is_err());
        assert!(validate_cidr("not-an-ip/24").is_err());
    }
}
