# robertparker

robertparker grades domains. Get it? Like Domaine where wine is made. And he grades them...

It's a Go library and command line tool that:

- **Parses domains** into public suffix, registrable label, and subdomains, handling Unicode and punycode, and telling ICANN TLDs like `.com` apart from private platforms like `appspot.com`.
- **Scores them** with Shannon entropy and Levenshtein distance.
- **Checks and grades** their DNS, DNSSEC, email authentication, TLS, and HTTP headers, A to F.
- **Finds lookalikes**, either by generating typos of a domain and looking them up, or by matching certificate logs against brands.

## Install

Requires Go 1.27.4 or later.

```
go install github.com/mikecb/robertparker/cmd/robertparker@latest   # command line
go get github.com/mikecb/robertparker                               # library
```

Or download a binary from a [release](https://github.com/mikecb/robertparker/releases),
for Linux, macOS or Windows. Every archive carries signed build provenance.
Before unpacking one, check that it was built in this repository, by the
release workflow, from that tag:

```
gh attestation verify robertparker_0.1.0_linux_amd64.tar.gz \
  --repo mikecb/robertparker \
  --signer-workflow mikecb/robertparker/.github/workflows/release.yml \
  --source-ref refs/tags/v0.1.0
```

To release, push a tag `vX.Y.Z` on master. The Release workflow publishes
only if the tag is on master, the checks pass on it, every binary builds,
and the provenance verifies.

## Command line

Domains come from arguments, a file with `-f`, or stdin. Output is one JSON object per line by default, or columns with `-o text`.

```
$ robertparker -o text www.google.com login.d1y6jrbzotnyjg.cloudfront.net
DOMAIN                               SUFFIX          SECONDARY       SUBDOMAINS  ICANN  ENTROPY
google.com                           com             google          -           true   1.918
login.d1y6jrbzotnyjg.cloudfront.net  cloudfront.net  d1y6jrbzotnyjg  login       false  3.722

$ robertparker -checks email,tls,web -o text mozilla.org
DOMAIN       GRADE  AREAS                SEVERITY  CHECK              MESSAGE
mozilla.org  B      email=A,tls=A,web=B  info      dmarc-removed-tag  Uses the pct tag, which RFC 9989 removed.
mozilla.org  B      email=A,tls=A,web=B  warning   web-hsts           Strict-Transport-Security has a max-age under a year.
...

$ robertparker -suspicious -o text paypal.com
DOMAIN      SUSPICION  LOOKALIKE   ASCII       REGISTRAR        REGISTERED  REASONS
paypal.com  high       paypcl.com  paypcl.com  NameCheap, Inc.  2026-04-10  has a different registrar from the original, ...
...

$ robertparker -watch -suspicious -o text paypal.com
SEEN                 BRAND       KIND  SUSPICION  NAME              ASCII             SOURCE                        REASONS
2026-11-05 16:44:53  paypal.com  word  high       paypal-login.top  paypal-login.top  Let's Encrypt Sycamore2027h1  ...
```

The main flags:

| Flag | What it does |
| --- | --- |
| `-checks dns,email,tls,web` | Check and grade those areas. `tls-probe` also offers servers old protocols and weak ciphers. |
| `-records` | Collect DNS records. |
| `-permute` | Generate typo permutations. |
| `-lookup` | Find which permutations exist, using DNS only. |
| `-registration`, `-suspicious` | Rank lookalikes by registration, and optionally show only the suspicious ones. |
| `-watch`, `-match file` | Find names that imitate the given brands, in certificate logs or a list of names. |

See [docs/cli.md](docs/cli.md) for every flag.

## Library

```go
d := robertparker.NewDomain("login.d1y6jrbzotnyjg.cloudfront.net")
fmt.Println(d.Suffix, d.Secondary, d.Tertiary, d.ICANN) // cloudfront.net d1y6jrbzotnyjg [login] false
fmt.Println(robertparker.Entropy(d))                    // 3.7216117239699007

for _, p := range robertparker.Permute(robertparker.NewDomain("example.com")) {
	fmt.Println(p.Fuzzer, p.Domain, p.ASCII) // addition examplea.com examplea.com, ...
}
```

To analyze many domains, `Process` streams them through a pool of workers, running a list of `Analyzer`s on each. A `Limiter` caps the calls to a shared service.

```go
dns := robertparker.NewLimiter(50, 200) // 50 at once, 200 a second
opts := robertparker.Options{
	Workers:   100,
	Timeout:   30 * time.Second,
	Analyzers: []robertparker.Analyzer{
		robertparker.DNSAnalyzer("", dns),
		robertparker.EmailAnalyzer(net.DefaultResolver, http.DefaultClient, dns),
		robertparker.GradeAnalyzer,
	},
}
for r := range robertparker.Process(ctx, domains, opts) {
	fmt.Println(r.Domain.FQDN, r.Domain.Grade, r.Err)
}
```

| Function | What it does |
| --- | --- |
| `NewDomain` | Splits a domain using the [Public Suffix List](https://publicsuffix.org/). |
| `Entropy`, `Levenshtein` | Shannon entropy of the labels below the suffix, and edit distance in Unicode characters. |
| `Permute` | Generates typo lookalikes of the registrable label. |
| `Process`, `NewLimiter` | Analyze a stream of domains concurrently, and rate-limit external calls. |
| `DNSAnalyzer`, `EmailAnalyzer`, `WebAnalyzer` | Add findings about a domain's DNS, email, TLS, and web setup. |
| `RecordsAnalyzer` | Collects DNS records. |
| `Grade`, `GradeAnalyzer` | Turn findings into letter grades. |
| `LookalikeAnalyzer`, `RegistrationAnalyzer` | Find which permutations exist, and rank them. |
| `NewBrandMatcher`, `CTReader` | Match names from certificate logs or a list against brands. |

## Docs

- [Checks and grades](docs/checks.md): what each DNS, email, TLS, and web check looks for, and how grades are worked out.
- [Lookalikes](docs/lookalikes.md): permutations, lookups, ranking, and brand matching.
- [Command line](docs/cli.md): every flag, output formats, and exit codes.
- [Lookalike evaluation](docs/lookalike-evaluation.md): how well this finds real phishing.
- [TODO.md](TODO.md): what's next.

## Development

```
go build ./... && go vet ./... && go test ./...
```

CI runs gofmt, the build, vet, and tests with the race detector on amd64 and arm64.

## License

MIT. See [license.md](license.md).
