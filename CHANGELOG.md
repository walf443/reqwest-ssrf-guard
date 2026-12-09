# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-09

This release fixes two security issues. Both change which addresses are
denied, so they ship as a minor-version bump; nothing that was previously
denied is now allowed.

### Security

#### `deny_local_network()` missed some non-public ranges (GHSA-35wc-4f6q-j88j)

- `deny_local_network()` now also rejects `192.0.0.0/24` (which holds
  Oracle Cloud Classic's metadata address, `192.0.0.192`) and
  IPv4-compatible IPv6 addresses (`::a.b.c.d`) whose embedded IPv4 address
  is local. Both were previously allowed.
- `deny_local_network()` also rejects multicast (`224.0.0.0/4`,
  `ff00::/8`), reserved `240.0.0.0/4`, deprecated site-local `fec0::/10`,
  Teredo (`2001::/32`) and local-use NAT64 (`64:ff9b:1::/48`, RFC8215). The
  last one matters most: a network using that prefix for NAT64 could reach
  `127.0.0.1` through `64:ff9b:1::7f00:1`.
- IPv4-translated IPv6 addresses (`::ffff:0:a.b.c.d`, SIIT, RFC7915) are
  now unwrapped and checked against the IPv4 rules, like IPv4-mapped and
  IPv4-compatible addresses.
- If you relied on any of the newly denied addresses, re-allow them with
  `allow_cidr`, which takes precedence over `deny_local_network()`.

Thanks to @notzenco for reporting this issue.

The following ranges are intentionally **not** denied by
`deny_local_network()`:

- `198.18.0.0/15` (benchmarking): proxies such as Clash and Surge use it
  for fake-IP DNS, where every hostname resolves into this range, so
  denying it would break all requests in those environments.
- Documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`, `2001:db8::/32`): not routed to internal services in
  practice.
- Azure WireServer (`168.63.129.16`): a public address; see below.

Use `deny_cidr` if you need any of them denied.

#### IPv4 deny rules could be bypassed via IPv6-embedded addresses (GHSA-7x3m-3gp9-wcpf)

- IPv4 deny rules added with `deny_cidr` / `deny_ip_when` could be bypassed
  by an IPv6 address carrying the same IPv4 destination, e.g.
  `::ffff:203.0.113.5` as an IP literal or an attacker-controlled AAAA
  record. Deny rules are now also checked against the embedded IPv4
  address (IPv4-mapped, IPv4-compatible, IPv4-translated, NAT64
  `64:ff9b::/96` and 6to4). Allow rules still match only the address
  as-is. `deny_local_network()` was not affected.
- Forms whose IPv4 position is not fixed (local-use NAT64
  `64:ff9b:1::/48`, network-specific NAT64 prefixes, Teredo, ISATAP) are
  not unwrapped. If your network routes such a prefix, deny it with
  `deny_cidr`; `deny_local_network()` already denies `64:ff9b:1::/48` and
  Teredo outright.

### Documentation

- Document that Azure WireServer (`168.63.129.16`) is not covered by
  `deny_local_network()`, and how to deny it with `deny_cidr`.

## [0.2.0] - 2026-09-28

### Breaking changes

- `AclError` is now `#[non_exhaustive]`, so new rejection reasons can be
  added later without another breaking release. A `match` on `AclError`
  now needs a wildcard (`_ =>`) arm. Code that only checks *whether* an
  error is an `AclError` (e.g. via `downcast_ref`) is unaffected. (#17)
- The minimum supported Rust version is now declared as 1.87
  (`rust-version` in `Cargo.toml`).

### Added

- Port rules: `Acl::deny_non_default_ports()` rejects URLs with an explicit
  port other than the scheme's default (e.g. `http://host:6379/`), and
  `Acl::allow_ports([...])` adds exceptions. The new variant
  `AclError::DeniedPort(u16)` reports these rejections, and
  `Acl::is_allowed_port` is available too. Port rules are opt-in and are
  enforced by `validate_url`, the redirect policy and the middleware. (#18)

### Documentation

- The Quick start now shows the recommended setup:
  `deny_non_default_ports()`, plus reqwest's `https_only(true)` and
  `no_proxy()`, with the reason for each. (#18, #20, #21)
- New section on the proxy gap: with `HTTP_PROXY` / `HTTPS_PROXY` /
  `ALL_PROXY` set, the proxy resolves the target hostname, so the ACL's IP
  rules don't apply to domain names. `Acl::configure` does not change proxy
  settings. (#21)

### Internal

- Split `src/lib.rs` into private modules. The public API is unchanged. (#19)

## [0.1.0] - 2026-06-08

- Initial release.

[0.3.0]: https://github.com/walf443/reqwest-ssrf-guard/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/walf443/reqwest-ssrf-guard/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/walf443/reqwest-ssrf-guard/releases/tag/v0.1.0
