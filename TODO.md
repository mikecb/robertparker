# TODO

What's done is described in the [docs](README.md#docs). Checks marked *(intrusive)* send something a normal client wouldn't, so they must be off unless asked for, since this tool runs on domains the user may not own.

## Performance
- [ ] Make JSON encoding cheaper. It's about half the worker time with `-permute`.
- [ ] Measure scaling past 4 cores, which the development machine couldn't.
- [ ] gRPC service.

## Lookalikes
- [ ] Registration data for TLDs without RDAP, like `.io`, `.co`, `.de`, and `.us`. Likely WHOIS.
- [ ] Have `-watch` resume where it stopped, rather than at the end of each log.
- [ ] Read certificate logs without names tiles, including RFC 6962 logs. Full entries cost over 20 times the bandwidth.
- [ ] Rank names under private suffixes like `pages.dev`, which are all `unknown` now.
- [ ] A better sign than a recent registration for certificate log matches, since new certificates lean towards new domains anyway.
- [ ] Retest the ranking on phishing domains while they're live, collected over time with `-watch`.
- [ ] Homoglyphs beyond Latin.

## Abuse
- [ ] Check Safe Browsing and VirusTotal for the domain and its subdomains.

## DNS
- [ ] Flag wildcard records.
- [ ] Dangling CNAMEs on services that still resolve, like GitHub Pages and S3, from their error pages. Needs an HTTP request per name.
- [ ] Look at more subdomains than the common ones, for example from certificate logs.
- [ ] Check that the domains behind name servers and MX hosts are registered, since an expired one hands over the zone or its mail.
- [ ] Validate all of a zone's records and its NSEC/NSEC3 proofs, not just the keys and SOA.
- [ ] Verify Ed448 signatures, which Go can't do yet.
- [ ] NSEC3 uses no extra iterations and no salt (RFC 9276).
- [ ] Zone transfers (AXFR) are refused *(intrusive)*.
- [ ] Name servers aren't open resolvers *(intrusive)*.
- [ ] Name servers don't give away their version through `version.bind` *(intrusive)*.

## Email
- [ ] DANE TLSA records for MX hosts (RFC 7672). Reported, but not credited, like DNSSEC.
- [ ] MX hosts offer STARTTLS with TLS 1.2+ and a valid certificate. Many networks block port 25, so report when it can't connect.
- [ ] Spam blocklists for mail servers. Most refuse public resolvers and have usage terms, so this needs its own resolver and `Limiter`.
- [ ] MX hosts aren't open relays *(intrusive)*. Stop at `RCPT TO`, and never send a message.

## TLS
- [ ] Revocation, through CRLs or OCSP, without requiring OCSP stapling.
- [ ] Make missing post-quantum key exchange a failure, not a warning, as adoption grows.
- [ ] Heartbleed, ROBOT, and similar *(intrusive)*.

## Web
- [ ] No mixed content on the landing page.
- [ ] Third-party scripts use Subresource Integrity.
- [ ] `TRACE` and unneeded methods are disabled *(intrusive)*.
- [ ] Directory listing is off *(intrusive)*.
- [ ] Files like `.git/config`, `.env`, and backups aren't exposed *(intrusive)*.
