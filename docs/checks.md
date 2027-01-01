# Checks and grades

Each analyzer adds a `Finding` to `d.Findings` for each problem it finds: a check ID, a severity (failure, warning, information, or unknown), a message, and the standard it comes from. `Grade` turns them into letter grades.

All of the checks are passive unless asked otherwise: they read public DNS records and make the requests a browser would. A lookup that fails, like a timeout, is a `SeverityUnknown` finding and an error, never a missing record, so a network problem can't make a domain look misconfigured.

- [Grades](#grades)
- [DNS](#dns)
- [Email](#email)
- [TLS and web](#tls-and-web)
- [Probing TLS](#probing-tls)

## Grades

Each area checked gets a grade in `d.Grades`, and `d.Grade` is the worst of them, since a strong area doesn't make up for a weak one.

An area starts at 100 and loses 40 for a failure and 15 for a warning, or 10 for a warning in `web` and `dns`, which have more checks about hardening. Each check costs once, at its worst. Information costs nothing. 90 or more is an A, 80 a B, 70 a C, 60 a D, and lower an F.

An area that doesn't apply, like `web` on a domain with no web server, gets no grade. Nor does an area where a check couldn't finish, and then there's no overall grade either. Run `GradeAnalyzer` after the analyzers that add findings.

## DNS

`RecordsAnalyzer(server, limiter)` collects A, AAAA, CNAME, NS, SOA, MX, TXT, CAA, DS, DNSKEY, HTTPS, and SVCB records into `d.Records`, in zone file format, with one query per type, since ANY is unreliable (RFC 8482). An empty `server` uses the system's resolver. Types that can't be looked up are counted in `d.RecordFailures`.

`DNSAnalyzer(server, limiter)` grades the zone. It checks the registrable domain, so `mail.example.com` is checked as `example.com`.

| Check | Standard | What it looks for |
| --- | --- | --- |
| `dns-ns-count` | RFC 2182 | More than one name server |
| `dns-ns-network` | RFC 2182 | The name servers aren't all on one /24 |
| `dns-ns-resolve` | RFC 2182 | Each name server resolves |
| `dns-ns-cname` | RFC 2181 | Name servers aren't CNAMEs |
| `dns-ns-ipv6` | | No name server has an IPv6 address, as information |
| `dns-ns-lame` | RFC 1034 | Each name server answers for the zone with authority |
| `dns-ns-respond` | RFC 1034 | Each name server replies. A warning, since the query could have been dropped on the way |
| `dns-ns-parent` | RFC 1034 | The parent zone and the name servers list the same name servers |
| `dns-ns-serial` | RFC 1034 | Name servers under one domain have the same SOA serial. Across domains, a difference is information |
| `dns-ns-tcp` | RFC 7766 | Each name server answers over TCP |
| `dns-ns-ipv6-answer` | | Each name server with an IPv6 address answers on it |
| `dns-ns-untested` | | TCP or IPv6 doesn't work from here, as information |
| `dns-soa` | RFC 1912 | There's an SOA record |
| `dns-soa-timers` | RFC 1912 | Retry isn't longer than refresh, and expire covers both. Unusual values are information |
| `dns-address` | RFC 6890 | A and AAAA records aren't private, loopback, or link-local |
| `dns-mx-cname` | RFC 2181 | Mail servers aren't CNAMEs |
| `dns-caa` | RFC 8659 | CAA records limit who can issue certificates |
| `dns-caa-critical` | RFC 8659 | No unknown property is marked critical |
| `dns-dangling` | | Common subdomains don't CNAME to names that don't exist |
| `dnssec-status` | RFC 4034 | Whether the zone is signed, as information |
| `dnssec-chain` | RFC 4034 | A DS record at the parent matches a key, and signatures validate from the root down |
| `dnssec-signature` | RFC 4034 | Each name server serves validly signed keys and SOA, in date |
| `dnssec-expiry` | RFC 4034 | Signatures have at least a tenth of their lifetime left |
| `dnssec-ds-digest` | RFC 9904 | DS records use SHA-256 or better |
| `dnssec-algorithm` | RFC 9904, NIST | Keys don't use a deprecated algorithm, like RSA/SHA-1, ECDSA P-256, or Ed25519 |

Things worth knowing:

- **Name servers are asked directly**, as well as through the resolver, since a resolver hides a broken server while another works. If none can be reached, that's more likely the network than the domain, so the area gets no grade. Servers at private or loopback addresses are never queried.
- **Dangling CNAMEs** hand the name to whoever claims the target next. It's a failure if anyone can claim it (the target's domain isn't registered, or it's on a service like Azure), a warning for other providers, and information under the domain itself. Only about 30 common subdomains are looked at, and targets that resolve to a "site not found" page aren't caught.
- **DNSSEC never earns credit.** A zone gets the same grade signed or unsigned, and only loses marks for broken or weak signing, since a mistake there takes the domain offline. Signatures are validated here from the root's trust anchors, for each name server. If every server has a problem it's a failure, and if only some do it's a warning. Only the keys and SOA are validated, not every record or denial-of-existence proofs. Ed448 can't be verified in Go, so it's reported as unchecked.
- **ECDSA P-256 and Ed25519 (algorithms 13 and 15) are warnings**, since NIST's Cryptographic Algorithm Transition Timelines (December 2026) deprecate elliptic curves under 384 bits. RFC 9904 still recommends them, so the finding names NIST as its source.
- **It's about 45 queries a domain**, so the default `-rate` checks about 2 domains a second.

## Email

`EmailAnalyzer(resolver, client, limiter)` reads DNS records and any MTA-STS policy, and never connects to a mail server. It checks the registrable domain. `net.DefaultResolver` works as the resolver, and `client` can be nil.

Missing newer protections, like MTA-STS and TLS-RPT, are only information. What costs a domain is something present but broken.

| Check | Standard | What it looks for |
| --- | --- | --- |
| `spf-record` | RFC 7208 | Exactly one SPF record |
| `spf-syntax` | RFC 7208 | Valid mechanisms and modifiers |
| `spf-all` | RFC 7208 | Ends in `-all` or `~all`, following redirects |
| `spf-lookups` | RFC 7208 | At most 10 DNS lookups |
| `spf-include` | RFC 7208 | Includes and redirects each find one SPF record |
| `spf-ptr` | RFC 7208 | No deprecated `ptr` mechanism |
| `dmarc-record` | RFC 9989 | Exactly one record, found with the DNS tree walk |
| `dmarc-policy` | RFC 9989 | A policy of `quarantine` or `reject` |
| `dmarc-subdomain-policy` | RFC 9989 | `sp` and `np` don't weaken it |
| `dmarc-testing` | RFC 9989 | Not in test mode (`t=y`) |
| `dmarc-removed-tag` | RFC 9989 | No `pct`, `rf`, or `ri` tags |
| `dmarc-reporting` | RFC 9989 | A valid `rua` |
| `dmarc-report-authorization` | RFC 9990 | External report destinations authorize the reports |
| `mx-record` | RFC 5321 | MX records can be read |
| `mx-resolve` | RFC 5321 | Each mail server resolves |
| `mx-null` | RFC 7505 | A null MX isn't mixed with real mail servers |
| `mx-reverse-dns` | RFC 5321 | Forward-confirmed reverse DNS, as information |
| `parked-spf`, `parked-dmarc` | RFC 7208, RFC 9989 | A parked domain has SPF `-all` and DMARC `reject` |
| `parked-null-mx` | RFC 7505 | A parked domain has a null MX, as information |
| `mta-sts` | RFC 8461 | A policy that can be fetched, in `enforce` mode |
| `mta-sts-mx` | RFC 8461 | The policy covers every mail server |
| `tls-rpt` | RFC 8460 | One valid record |
| `dkim-key` | RFC 6376, RFC 8301 | Keys at common selectors are at least 2048 bits. None found is information, since selectors can't be listed |
| `dkim-hash` | RFC 8301 | Keys allow SHA-256 |
| `dkim-testing` | RFC 6376 | Keys in test mode, as information |

A parked domain is one with no mail servers whose SPF authorizes no senders. DANE isn't checked yet.

## TLS and web

`WebAnalyzer(config, limiter)` requests a site the way a browser would. It checks the host as given, and tries `www` if a registrable domain doesn't answer. `WebConfig.TLS` and `WebConfig.Web` choose the areas, which come from the same requests. It connects without verifying, then verifies itself, so each certificate problem gets its own finding.

| Check | What it looks for |
| --- | --- |
| `tls-https` | The site serves HTTPS |
| `tls-handshake` | The TLS connection works |
| `tls-version` | TLS 1.2 or later, noting 1.2 as information |
| `tls-cipher` | A forward-secret AEAD cipher |
| `tls-post-quantum` | X25519MLKEM768 key exchange. A failure without it, since recorded traffic could be decrypted later |
| `tls-expiry` | Not expired, or in the last tenth of its lifetime |
| `tls-hostname` | The certificate is valid for the host |
| `tls-chain` | The certificate chains to a trusted root |
| `tls-lifetime` | Within the CA/Browser Forum limit for its issue date |
| `tls-key` | RSA of at least 2048 bits, or ECDSA of at least 384. P-256 and Ed25519 are warnings |
| `tls-signature` | No SHA-1 or MD5 signature |
| `tls-transparency` | Has Certificate Transparency timestamps |
| `web-https` | The site serves HTTPS |
| `web-https-redirect` | HTTP leads to HTTPS, and not back |
| `web-hsts` | `Strict-Transport-Security` for at least a year |
| `web-csp` | An enforced `Content-Security-Policy`, whose `script-src` (or `default-src` without it) has no `unsafe-inline` or `unsafe-eval`, and no wildcard in either |
| `web-framing` | CSP `frame-ancestors` or `X-Frame-Options` |
| `web-nosniff` | `X-Content-Type-Options: nosniff` |
| `web-referrer` | `Referrer-Policy` doesn't send full URLs to other sites |
| `web-cookies` | Cookies are `Secure` |
| `web-cors` | Credentialed responses don't allow other origins |
| `web-permissions`, `web-coop` | `Permissions-Policy` and `Cross-Origin-Opener-Policy`, as information |
| `web-obsolete`, `web-disclosure` | Obsolete headers and version numbers, as information |
| `web-security-txt` | A `security.txt` that hasn't expired |

A normal connection only shows the best a server offers, so old protocols it also accepts won't show here. HSTS preload lists aren't consulted.

A P-256 or Ed25519 certificate key is a warning rather than a failure, since neither is broken and most ECDSA certificates use P-256. It comes from NIST's Cryptographic Algorithm Transition Timelines (December 2026), which deprecate elliptic curves under 384 bits. Only the site's own certificate is checked, not the CA's.

## Probing TLS

With `WebConfig.Probe` or `-checks tls-probe`, `WebAnalyzer` also offers the server what it shouldn't accept, using hand-built ClientHellos, and reads only the first reply. It's off by default because it sends what a normal client wouldn't, to domains the user may not own. It makes 10 connections a site, at most 3 at a time.

| Check | Severity | What it looks for |
| --- | --- | --- |
| `tls-legacy` | Warning | SSL 3.0, TLS 1.0 or 1.1, 3DES, or RSA key exchange is accepted |
| `tls-cipher-broken` | Failure | NULL, export, or RC4 ciphers are accepted |
| `tls-cipher-cbc` | Information | CBC ciphers are accepted |
| `tls-compression` | Failure | TLS compression is accepted (CRIME) |
| `tls-renegotiation` | Warning | No secure renegotiation (RFC 5746) |

`tls-legacy` is only a warning, since modern clients refuse these anyway, and sites like `google.com` keep them on purpose for old devices. CBC is information, since most sites accept it. A server that hangs up is taken as saying no. If it doesn't answer even a reasonable offer, nothing can be concluded, so the area gets no grade.
