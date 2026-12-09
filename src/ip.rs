use std::net::{IpAddr, Ipv4Addr};

/// Returns `true` if `ip` belongs to a local / non-routable network.
///
/// Concretely: IPv4 private ranges (RFC1918), loopback (`127.0.0.0/8`),
/// link-local (`169.254.0.0/16`), shared / CGNAT (`100.64.0.0/10`, RFC6598
/// — covers Alibaba Cloud's `100.100.100.200` metadata endpoint),
/// `0.0.0.0/8`, IETF protocol assignments (`192.0.0.0/24`, RFC6890),
/// multicast (`224.0.0.0/4`), reserved (`240.0.0.0/4`, RFC1112, including
/// broadcast); IPv6 loopback (`::1`), unspecified (`::`), unique local
/// (`fc00::/7`), link-local (`fe80::/10`), deprecated site-local
/// (`fec0::/10`, RFC3879), multicast (`ff00::/8`), Teredo (`2001::/32`),
/// local-use NAT64 (`64:ff9b:1::/48`, RFC8215), IPv4-mapped
/// (`::ffff:a.b.c.d`), IPv4-compatible (`::a.b.c.d`) and IPv4-translated
/// (`::ffff:0:a.b.c.d`, RFC7915) variants of the above, and IPv4 addresses
/// embedded in NAT64 (`64:ff9b::/96`, RFC6052) or 6to4 (`2002::/16`,
/// RFC3056) addresses (e.g. `64:ff9b::7f00:1` resolves to `127.0.0.1`).
///
/// NAT64 deployments using a network-specific prefix (anything other than
/// `64:ff9b::/96` or `64:ff9b:1::/48`) cannot be recognised generically; on
/// such networks, deny the prefix explicitly with `Acl::deny_cidr`.
///
/// AWS / GCP / Azure / DigitalOcean / Oracle / Hetzner / IBM Cloud
/// metadata endpoints all live in `169.254.169.254` (link-local) and are
/// therefore covered. Oracle Cloud Classic additionally serves metadata at
/// `192.0.0.192`, covered by `192.0.0.0/24`. AWS IPv6 metadata
/// (`fd00:ec2::254`) falls inside the IPv6 ULA range and is covered too.
///
/// **Not covered:** Azure WireServer (`168.63.129.16`). It is a public
/// address reachable from Azure VMs that serves instance configuration, so
/// it is outside the scope of "local network". On Azure, deny it
/// explicitly with `Acl::deny_cidr("168.63.129.16/32".parse().unwrap())`.
pub fn is_local_network(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                // 0.0.0.0/8 ("this network")
                || oct[0] == 0
                // 100.64.0.0/10 — RFC6598 shared address space / CGNAT
                || (oct[0] == 100 && (oct[1] & 0xc0) == 0x40)
                // 192.0.0.0/24 — IETF protocol assignments (RFC6890), includes
                // Oracle Cloud Classic's 192.0.0.192 metadata endpoint. The
                // whole block is denied, including the globally reachable
                // PCP / TURN anycast addresses 192.0.0.9 and 192.0.0.10,
                // which are not HTTP targets.
                || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0)
                // 240.0.0.0/4 — reserved, used as extra private space by
                // some networks (e.g. GKE). Also contains the limited
                // broadcast address 255.255.255.255.
                || oct[0] >= 240
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            let segs = v6.segments();
            // Deprecated site-local fec0::/10, still routed by some stacks
            if segs[0] & 0xffc0 == 0xfec0 {
                return true;
            }
            // Teredo 2001::/32 tunnels to an IPv4 host; never a direct
            // destination
            if segs[0] == 0x2001 && segs[1] == 0 {
                return true;
            }
            // Local-use NAT64 64:ff9b:1::/48 (RFC8215). The operator picks
            // where the IPv4 address sits, so deny the whole prefix.
            if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 1 {
                return true;
            }
            // Unique local fc00::/7
            if segs[0] & 0xfe00 == 0xfc00 {
                return true;
            }
            // Link-local fe80::/10
            if segs[0] & 0xffc0 == 0xfe80 {
                return true;
            }
            // IPv6 forms that carry an IPv4 destination (IPv4-mapped,
            // IPv4-compatible, IPv4-translated, NAT64, 6to4) — re-check the
            // embedded address against the v4 rules.
            if let Some(v4) = embedded_ipv4(ip) {
                return is_local_network(IpAddr::V4(v4));
            }
            false
        }
    }
}

/// Returns the IPv4 destination carried inside an IPv6 address, if any.
///
/// Recognised forms: IPv4-mapped (`::ffff:a.b.c.d`), IPv4-compatible
/// (`::a.b.c.d`, except `::` and `::1`), IPv4-translated
/// (`::ffff:0:a.b.c.d`, RFC7915), the NAT64 well-known prefix
/// (`64:ff9b::/96`, RFC6052) and 6to4 (`2002::/16`, RFC3056). Connecting to
/// any of these can reach the embedded IPv4 host (directly on dual-stack
/// sockets for IPv4-mapped, or via a translator / relay for the others), so
/// IP rules must consider the embedded address too. Returns `None` for IPv4
/// input and for any other IPv6 address.
pub(crate) fn embedded_ipv4(ip: IpAddr) -> Option<Ipv4Addr> {
    let IpAddr::V6(v6) = ip else {
        return None;
    };
    if v6.is_unspecified() || v6.is_loopback() {
        return None;
    }
    v6.to_ipv4()
        .or_else(|| embedded_ipv4_in_prefix(v6.segments()))
}

/// Extracts an IPv4 address embedded in an IPv6 address via the NAT64
/// well-known prefix (`64:ff9b::/96`, RFC6052), 6to4 (`2002::/16`, RFC3056)
/// or the SIIT IPv4-translated prefix (`::ffff:0:0:0/96`, RFC7915).
///
/// These transition mechanisms carry an IPv4 destination inside the IPv6
/// address, so e.g. `64:ff9b::7f00:1` maps to `127.0.0.1` and `2002:7f00:1::`
/// maps to `127.0.0.1` — both classic SSRF bypasses on networks where a
/// translating gateway is present. Returns `None` for any other address.
fn embedded_ipv4_in_prefix(segs: [u16; 8]) -> Option<Ipv4Addr> {
    // NAT64 well-known prefix 64:ff9b::/96 — IPv4 is the last 32 bits.
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ));
    }
    // IPv4-translated ::ffff:0:0:0/96 (SIIT, RFC7915) — IPv4 is the last
    // 32 bits. Not covered by `Ipv6Addr::to_ipv4`.
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0xffff
        && segs[5] == 0
    {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ));
    }
    // 6to4 2002::/16 — IPv4 is bits 16..48 (segs[1] and segs[2]).
    if segs[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xff) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xff) as u8,
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::*;

    // --- embedded_ipv4 ----------------------------------------------------

    #[test]
    fn embedded_ipv4_extracts_all_forms() {
        let want = Some(Ipv4Addr::new(203, 0, 113, 5));
        for ip in [
            "::ffff:203.0.113.5",
            "::203.0.113.5",
            "::ffff:0:203.0.113.5",
            "64:ff9b::203.0.113.5",
            "2002:cb00:7105::",
        ] {
            assert_eq!(embedded_ipv4(v6(ip)), want, "{ip}");
        }
    }

    #[test]
    fn embedded_ipv4_ignores_other_addresses() {
        for ip in ["::", "::1", "2606:4700:4700::1111", "64:ff9b:1::cb00:7105"] {
            assert_eq!(embedded_ipv4(v6(ip)), None, "{ip}");
        }
        assert_eq!(embedded_ipv4(v4("203.0.113.5")), None);
    }

    // --- is_local_network -------------------------------------------------

    #[test]
    fn denies_ipv4_private_ranges() {
        for ip in [
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
        ] {
            assert!(is_local_network(v4(ip)), "{ip} should be denied");
        }
    }

    #[test]
    fn denies_ipv4_loopback_and_linklocal_and_zero_and_broadcast() {
        for ip in [
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "0.1.2.3",
            "255.255.255.255",
        ] {
            assert!(is_local_network(v4(ip)), "{ip} should be denied");
        }
    }

    #[test]
    fn allows_public_ipv4() {
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "172.15.0.1",
            "172.32.0.1",
            "93.184.215.14",
        ] {
            assert!(!is_local_network(v4(ip)), "{ip} should be allowed");
        }
    }

    #[test]
    fn denies_cgnat_range() {
        // 100.64.0.0/10 — RFC6598 shared address space.
        // Includes Alibaba Cloud's `100.100.100.200` metadata endpoint.
        for ip in [
            "100.64.0.0",
            "100.64.0.1",
            "100.100.100.200",
            "100.127.255.255",
        ] {
            assert!(is_local_network(v4(ip)), "{ip} should be denied (CGNAT)");
        }
    }

    #[test]
    fn allows_addresses_adjacent_to_cgnat() {
        // Guard against an over-broad mask catching neighbours of 100.64.0.0/10.
        for ip in ["100.63.255.255", "100.128.0.0", "99.255.255.255"] {
            assert!(!is_local_network(v4(ip)), "{ip} should be allowed");
        }
    }

    #[test]
    fn denies_cloud_metadata_endpoints() {
        // Sanity check for the most common cloud metadata IPs.
        assert!(
            is_local_network(v4("169.254.169.254")),
            "AWS/GCP/Azure IMDS"
        );
        assert!(is_local_network(v4("100.100.100.200")), "Alibaba IMDS");
        assert!(is_local_network(v6("fd00:ec2::254")), "AWS IPv6 IMDS");
    }

    #[test]
    fn denies_oracle_metadata() {
        // Oracle Cloud also serves instance metadata at 192.0.0.192, inside
        // 192.0.0.0/24 (IETF protocol assignments, RFC6890).
        // The whole block is denied, including the PCP / TURN anycast
        // addresses 192.0.0.9 and 192.0.0.10.
        for ip in [
            "192.0.0.0",
            "192.0.0.9",
            "192.0.0.10",
            "192.0.0.192",
            "192.0.0.255",
        ] {
            assert!(is_local_network(v4(ip)), "{ip} should be denied");
        }
        assert!(is_local_network(v6("::ffff:192.0.0.192")));
        assert!(is_local_network(v6("::c000:c0")), "IPv4-compatible");
    }

    #[test]
    fn allows_addresses_adjacent_to_oracle_metadata() {
        for ip in ["191.255.255.255", "192.0.1.0"] {
            assert!(!is_local_network(v4(ip)), "{ip} should be allowed");
        }
    }

    #[test]
    fn azure_wireserver_is_not_local() {
        // Azure WireServer is a public address and intentionally outside
        // the scope of is_local_network; users on Azure deny it explicitly
        // with deny_cidr (see the doc comment and README).
        assert!(!is_local_network(v4("168.63.129.16")));
    }

    #[test]
    fn denies_ipv4_multicast_and_reserved() {
        // 224.0.0.0/4 multicast and 240.0.0.0/4 reserved (used as extra
        // private space by some networks, e.g. GKE).
        for ip in [
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "254.255.255.255",
        ] {
            assert!(is_local_network(v4(ip)), "{ip} should be denied");
        }
        assert!(!is_local_network(v4("223.255.255.255")));
    }

    #[test]
    fn denies_ipv6_multicast_and_site_local() {
        // ff00::/8 multicast and deprecated site-local fec0::/10.
        for ip in ["ff02::1", "ff0e::1", "fec0::1", "feff:ffff::1"] {
            assert!(is_local_network(v6(ip)), "{ip} should be denied");
        }
    }

    #[test]
    fn denies_teredo() {
        // 2001::/32 tunnels to an IPv4 address and is never a direct
        // destination.
        for ip in ["2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2"] {
            assert!(is_local_network(v6(ip)), "{ip} should be denied");
        }
        assert!(!is_local_network(v6("2001:4860:4860::8888")));
    }

    #[test]
    fn denies_ipv6_local() {
        for ip in ["::1", "::", "fc00::1", "fd12:3456::1", "fe80::1"] {
            assert!(is_local_network(v6(ip)), "{ip} should be denied");
        }
    }

    #[test]
    fn allows_public_ipv6() {
        for ip in ["2001:4860:4860::8888", "2606:4700:4700::1111"] {
            assert!(!is_local_network(v6(ip)), "{ip} should be allowed");
        }
    }

    #[test]
    fn denies_ipv4_mapped_local() {
        assert!(is_local_network(v6("::ffff:127.0.0.1")));
        assert!(is_local_network(v6("::ffff:192.168.1.1")));
        assert!(!is_local_network(v6("::ffff:8.8.8.8")));
    }

    #[test]
    fn denies_ipv4_compatible_local() {
        // Deprecated IPv4-compatible form ::a.b.c.d (::/96, RFC4291).
        assert!(is_local_network(v6("::127.0.0.1")));
        assert!(is_local_network(v6("::10.0.0.1")));
        assert!(is_local_network(v6("::169.254.169.254")));
        assert!(!is_local_network(v6("::8.8.8.8")));
    }

    #[test]
    fn denies_nat64_embedded_local() {
        // 64:ff9b::/96 well-known prefix with a local IPv4 embedded.
        assert!(is_local_network(v6("64:ff9b::7f00:1")), "127.0.0.1");
        assert!(is_local_network(v6("64:ff9b::a00:1")), "10.0.0.1");
        assert!(
            is_local_network(v6("64:ff9b::a9fe:a9fe")),
            "169.254.169.254 IMDS"
        );
        // A NAT64-embedded public address must still be allowed.
        assert!(!is_local_network(v6("64:ff9b::808:808")), "8.8.8.8");
    }

    #[test]
    fn denies_local_use_nat64() {
        // 64:ff9b:1::/48 (RFC8215) is local-use NAT64 space. Operators choose
        // where the IPv4 address sits, so deny the whole prefix.
        for ip in [
            "64:ff9b:1::7f00:1",
            "64:ff9b:1::a9fe:a9fe",
            "64:ff9b:1::808:808",
        ] {
            assert!(is_local_network(v6(ip)), "{ip} should be denied");
        }
    }

    #[test]
    fn denies_ipv4_translated_local() {
        // ::ffff:0:a.b.c.d (SIIT, RFC7915) with a local IPv4 embedded.
        assert!(is_local_network(v6("::ffff:0:7f00:1")), "127.0.0.1");
        assert!(is_local_network(v6("::ffff:0:a00:1")), "10.0.0.1");
        assert!(
            is_local_network(v6("::ffff:0:a9fe:a9fe")),
            "169.254.169.254 IMDS"
        );
        // A translated public address must still be allowed.
        assert!(!is_local_network(v6("::ffff:0:808:808")), "8.8.8.8");
    }

    #[test]
    fn denies_6to4_embedded_local() {
        // 2002::/16 with a local IPv4 embedded in bits 16..48.
        assert!(is_local_network(v6("2002:7f00:1::")), "127.0.0.1");
        assert!(is_local_network(v6("2002:a00:1::")), "10.0.0.1");
        assert!(
            is_local_network(v6("2002:a9fe:a9fe::")),
            "169.254.169.254 IMDS"
        );
        // A 6to4-embedded public address must still be allowed.
        assert!(!is_local_network(v6("2002:808:808::")), "8.8.8.8");
    }
}
