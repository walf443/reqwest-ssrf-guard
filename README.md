# reqwest-ssrf-guard

Mitigate SSRF and DNS rebinding in [`reqwest`](https://docs.rs/reqwest) by
filtering DNS lookups, redirect targets, and URL literals through an IP /
host ACL.

## Quick start

The most robust setup enables the `middleware` feature, so every outgoing
request — **including an initial URL whose host is an IP literal** — is
validated automatically and you can keep using the client like any other
`reqwest`-based client:

```toml
[dependencies]
reqwest-ssrf-guard = { version = "0.2", features = ["middleware"] }
```

```rust
# #[cfg(feature = "middleware")]
# fn demo() -> Result<(), Box<dyn std::error::Error>> {
use reqwest_ssrf_guard::Acl;
use reqwest_middleware::ClientBuilder;

let acl = Acl::new()
    .deny_local_network()
    .deny_non_default_ports();

let inner = acl
    .configure(reqwest::Client::builder())   // resolver + redirect policy
    // Ignore HTTP_PROXY / HTTPS_PROXY: a proxy resolves the target host itself,
    // so the ACL's DNS filtering would silently not apply to domain names.
    .no_proxy()
    // Defense in depth: even if an address slips past the ACL, TLS certificate
    // validation fails for internal hosts and DNS-rebinding targets, and
    // plain-HTTP-only services such as cloud metadata endpoints are unreachable.
    .https_only(true)
    .build()?;
let client = acl
    .configure_middleware(ClientBuilder::new(inner))              // validate_url on every request
    .build();
# let _ = client;
# Ok(())
# }
```

### Without the `middleware` feature

If you'd rather not pull in `reqwest-middleware`, hand the `Acl` to reqwest
directly. `configure` installs the resolver and the redirect policy, which
cover DNS lookups and redirect hops — but **the initial request URL is not
checked automatically**. You must call `validate_url` yourself before every
request, otherwise an IP-literal host such as `http://169.254.169.254/`
reaches the network without ever passing through the resolver:

```rust
# async fn demo(url: reqwest::Url) -> Result<(), Box<dyn std::error::Error>> {
use reqwest_ssrf_guard::Acl;

let acl = Acl::new()
    .deny_local_network()
    .deny_non_default_ports();
let client = acl
    .configure(reqwest::Client::builder())   // resolver + redirect policy
    // Ignore HTTP_PROXY / HTTPS_PROXY: a proxy resolves the target host itself,
    // so the ACL's DNS filtering would silently not apply to domain names.
    .no_proxy()
    // Defense in depth: even if an address slips past the ACL, TLS certificate
    // validation fails for internal hosts and DNS-rebinding targets, and
    // plain-HTTP-only services such as cloud metadata endpoints are unreachable.
    .https_only(true)
    .build()?;

acl.validate_url(&url)?;                  // REQUIRED: rejects IP-literal hosts and ports the resolver never sees
let resp = client.get(url).send().await?;
# let _ = resp;
# Ok(())
# }
```

`deny_local_network()` rejects RFC1918 private ranges, loopback, link-local,
shared / CGNAT (`100.64.0.0/10`, RFC6598), IPv6 ULA / link-local, IPv4-mapped
variants of the same, and other non-public ranges such as multicast, reserved
`240.0.0.0/4`, Teredo and local-use NAT64. This blocks the cloud
metadata endpoints used by AWS / GCP / Azure / DigitalOcean / Oracle /
Hetzner / IBM (all at `169.254.169.254`), Oracle Cloud Classic
(`192.0.0.192`) and Alibaba Cloud (`100.100.100.200`). If every address
returned for a hostname is denied, the request fails with `PermissionDenied`.

**Azure WireServer (`168.63.129.16`) is not covered.** It is a public
address, reachable only from Azure VMs, that serves instance configuration.
If you run on Azure, deny it explicitly:

```rust
# use reqwest_ssrf_guard::Acl;
let acl = Acl::new()
    .deny_local_network()
    .deny_cidr("168.63.129.16/32".parse().unwrap());
# assert!(!acl.is_allowed_ip("168.63.129.16".parse().unwrap()));
# assert!(!acl.is_allowed_ip("::ffff:168.63.129.16".parse().unwrap()));
```

IPv4 deny rules also apply to IPv6 addresses that carry the same IPv4
destination (`::ffff:168.63.129.16`, NAT64, 6to4, ...), so this cannot be
bypassed by wrapping the address in IPv6.

`deny_non_default_ports()` rejects URLs with an explicit non-default port
such as `http://example.com:6379/`, a common way to reach internal
services. Add `allow_ports([...])` if you need specific ports — see
[Port rules](#port-rules).

`https_only(true)` is reqwest's own setting, not part of this crate. reqwest
enforces it on the initial URL and on every redirect hop, so it needs neither
the middleware nor `validate_url`. It hardens the ACL further:

- A server must present a valid certificate for the requested hostname.
  Internal services rarely have one that a public trust store accepts, and
  after DNS rebinding the internal server behind the rebound address can't
  present one for the attacker's domain, so the TLS handshake fails before any
  HTTP request is sent.
- Services that only speak plain HTTP, such as the cloud metadata endpoints,
  become unreachable.
- Redirects that downgrade from HTTPS to HTTP are rejected.

It still opens a TCP connection, so it does not stop port probing on its own,
and it gives no protection if certificate validation is turned off (for example
with `danger_accept_invalid_certs`). Leave it out if you need to call
plain-HTTP endpoints.

`no_proxy()` is also a reqwest setting. By default reqwest sends requests
through the proxy named in `HTTP_PROXY` / `HTTPS_PROXY` (and `ALL_PROXY`).
With a proxy, the **proxy** resolves the target hostname, and the local
resolver only looks up the proxy's own address. The IP rules therefore never
see where a domain name really points, so the protection is silently off.
Keep `no_proxy()` unless your outbound traffic has to go through a proxy. In
that case set the proxy explicitly with `.proxy(...)` and make sure the proxy
enforces its own SSRF / egress rules. Also note that a proxy given by a
hostname is resolved through the ACL like any other host, so
`deny_local_network()` rejects it when that hostname points to a private
address.

## Customizing

Combine presets with explicit rules. **Explicit `allow_*` always wins over
`deny_*`**, so order does not matter and "deny a broad range, except for this
specific IP" reads naturally:

```rust
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use std::sync::Arc;
use reqwest_ssrf_guard::Acl;

let acl = Acl::new()
    .deny_local_network()
    .allow_cidr("192.168.1.100/32".parse()?)   // a single IP
    .deny_cidr("203.0.113.0/24".parse()?);     // a whole range

let client = reqwest::Client::builder()
    .dns_resolver(Arc::new(acl))
    .build()?;
# let _ = client;
# Ok(())
# }
```

Builder methods:

| Method | Effect |
| --- | --- |
| `deny_local_network()` | Append a deny rule covering all local-network ranges. |
| `deny_cidr(net)` / `allow_cidr(net)` | Deny / allow an entire CIDR block. For a single IP pass `/32` (v4) or `/128` (v6). |
| `deny_ip_when(\|ip\| ...)` / `allow_ip_when(\|ip\| ...)` | Custom IP predicates when CIDR isn't enough. |
| `deny_host(name)` / `allow_host(name)` | Match the exact hostname (case-insensitive). |
| `deny_host_suffix(suf)` / `allow_host_suffix(suf)` | Match by trailing-string suffix. Pass a leading dot to limit to strict subdomains (e.g. `".example.com"`). |
| `deny_host_when(\|h\| ...)` / `allow_host_when(\|h\| ...)` | Custom host predicate. The hostname is normalized (lowercased, trailing dot stripped) before being passed in. |
| `default_deny()` | Flip the default IP-layer decision — useful for allowlist mode. |
| `deny_non_default_ports()` | Reject URLs with an explicit non-default port (e.g. `:8080`). See [Port rules](#port-rules). |
| `allow_ports(ports)` | Exempt the given ports from `deny_non_default_ports()`, e.g. `allow_ports([8080, 8443])`. |

Allowlist example:

```rust
# use reqwest_ssrf_guard::Acl;
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let acl = Acl::new()
    .default_deny()
    .allow_cidr("1.1.1.1/32".parse()?)
    .allow_cidr("8.8.8.8/32".parse()?);
# let _ = acl;
# Ok(())
# }
```

## Host name rules

Host rules are checked **before** DNS resolution. They cover two cases the
IP layer can't: blocking a specific domain regardless of where it resolves,
and pre-trusting a host so it isn't filtered.

```rust
# use reqwest_ssrf_guard::Acl;
# fn main() {
let acl = Acl::new()
    .deny_local_network()
    .deny_host_suffix(".internal.corp")          // block a whole zone
    .deny_host("phishing.example")               // block a specific name
    .allow_host("api.example.com");              // trust this host fully
# let _ = acl;
# }
```

Semantics (same "explicit allow wins" model as the IP layer):

- **Host allow matches** → the connection is allowed, **and the IP layer is
  skipped**. ⚠ This means the SSRF / DNS rebinding protection is off for that
  host. Only use `allow_host*` for hosts you fully trust to resolve to safe
  addresses.
- **Host deny matches** → reject the request without resolving DNS at all.
- **No host rule matches** → fall through to the IP layer.

The hostname is lowercased and any trailing dot is stripped before
matching, so `Example.COM.` and `example.com` are equivalent.

## Port rules

Legitimate outbound requests rarely need a non-default port, while SSRF
payloads often use one to reach internal services (`:6379`, `:9200`, ...).
`deny_non_default_ports()` rejects any URL whose port differs from its
scheme's default, with `allow_ports` for exceptions:

```rust
# use reqwest_ssrf_guard::Acl;
# fn main() {
let acl = Acl::new()
    .deny_local_network()
    .deny_non_default_ports()   // http://host:8080/ → AclError::DeniedPort(8080)
    .allow_ports([8080, 8443]); // ...except these
# let _ = acl;
# }
```

- Only the **scheme's own** default port counts as default. URL parsing
  normalizes it away, so `http://host:80/` and `https://host:443/` are
  treated as having no port and pass, but `https://host:80/` and
  `http://host:443/` are rejected with `DeniedPort`. Use
  `allow_ports([80, 443])` if you want both ports allowed for either scheme.
- Port rules apply even to hosts matched by `allow_host*`.
- `default_deny()` does not affect ports.
- Port rules are enforced by `validate_url` and the redirect policy only —
  the resolver never sees ports. Use the `middleware` feature (or call
  `validate_url` yourself) so the initial request URL is checked too.

## Wiring the ACL into a client

There are three places where a request can land on a denied host, and each
of them needs the ACL plugged in separately:

| Layer | Covers | Misses |
| --- | --- | --- |
| **Resolver** (`dns_resolver`) | DNS lookups — initial request and any redirect to a domain | URLs / redirects whose host is an IP literal (DNS isn't consulted); port rules |
| **Redirect policy** (`redirect`) | Every redirect hop, including IP-literal targets and port rules | The initial URL itself |
| **`validate_url`** (or `middleware` feature) | The initial request URL, including IP-literal hosts and port rules | Anything reqwest decides to follow after that |

Use [`Acl::configure`] to install the first two in one shot:

```rust
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use std::time::Duration;
use reqwest_ssrf_guard::Acl;

let acl = Acl::new()
    .deny_local_network()
    .deny_host_suffix(".internal.corp");

let client = acl
    .configure(reqwest::Client::builder())   // resolver + redirect policy
    .timeout(Duration::from_secs(30))        // any other reqwest settings work
    .build()?;
# let _ = client;
# Ok(())
# }
```

That leaves the initial URL — handle it with either a manual `validate_url`
call or the `middleware` feature.

### Manual URL pre-check

```rust
# use reqwest_ssrf_guard::Acl;
# async fn demo(client: reqwest::Client, url: reqwest::Url) -> Result<(), Box<dyn std::error::Error>> {
let acl = Acl::new().deny_local_network();
acl.validate_url(&url)?;                       // rejects IP literals
let resp = client.get(url).send().await?;
# let _ = resp;
# Ok(())
# }
```

`Acl::validate_url` consults port rules, host rules and IP rules.

### `reqwest-middleware` integration (feature: `middleware`)

Enable the `middleware` feature to have `validate_url` run automatically
before every outgoing request:

```toml
[dependencies]
reqwest-ssrf-guard = { version = "0.2", features = ["middleware"] }
```

```rust
# #[cfg(feature = "middleware")]
# fn demo() -> Result<(), Box<dyn std::error::Error>> {
use reqwest_ssrf_guard::Acl;
use reqwest_middleware::ClientBuilder;

let acl = Acl::new().deny_local_network();

let inner = acl.configure(reqwest::Client::builder()).build()?;
let client = acl
    .configure_middleware(ClientBuilder::new(inner))
    .build();
# let _ = client;
# Ok(())
# }
```

A failed `validate_url` surfaces as
`reqwest_middleware::Error::Middleware(_)` wrapping the `AclError`. Use
`error.is_middleware()` to distinguish it from network errors.

## Custom logic

When the built-in presets aren't enough, drop into a closure via
`deny_ip_when` / `allow_ip_when` / `deny_host_when` / `allow_host_when`. The
closures can capture any state you like:

```rust
# fn main() {
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use reqwest_ssrf_guard::Acl;

let dynamic_blocklist: Arc<RwLock<HashSet<IpAddr>>> = Arc::default();

let acl = Acl::new()
    .deny_local_network()
    .deny_ip_when({
        let bl = dynamic_blocklist.clone();
        move |ip| bl.read().unwrap().contains(&ip)
    });
# let _ = acl;
# }
```
