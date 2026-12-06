# Command line

```
robertparker [flags] [domain ...]
```

Domains come from arguments, then `-f`, or from stdin if neither is given, one per line. Blank lines and `#` comments are ignored. Input is streamed, so lists can be any size.

```
$ robertparker -o text -permute example.com
DOMAIN       FUZZER         PERMUTATION     ASCII
example.com  addition       examplea.com    examplea.com
example.com  homoglyph      еxample.com     xn--xample-2of.com
...

$ robertparker -lookup -o text github.com
DOMAIN      FUZZER    LOOKALIKE    ASCII        MAIL  SHARED-NS  BROKEN-DNS  ADDRESSES
github.com  addition  githubb.com  githubb.com  yes   -          -           -
...

$ robertparker -match new-domains.txt -owned owned.txt -f brands.txt > matches.jsonl
```

## Flags

| Flag | What it does |
| --- | --- |
| `-f file` | Read domains from `file`, after any given as arguments. `-` reads stdin. |
| `-checks list` | Check and grade these areas: `dns`, `email`, `tls`, `web`. `tls-probe` is `tls` plus [probing](checks.md#probing-tls). See [Checks and grades](checks.md). |
| `-records` | Collect each domain's DNS records. |
| `-permute` | Generate typo permutations of each domain. |
| `-lookup` | Find which permutations exist, using DNS only. About 400 lookups, or 4 seconds, per domain. |
| `-registration` | Rank each lookalike by its registration. Implies `-lookup`. About 30 seconds for a well-known domain. |
| `-suspicious` | Only show lookalikes ranked `medium` or `high`. Implies `-registration`. |
| `-watch` | Treat the domains as brands, and follow certificate logs for [names that imitate them](lookalikes.md#brand-matching), until interrupted or `-timeout` runs out. Works with `-registration` and `-suspicious`, but not the other analysis flags. |
| `-match file` | Like `-watch`, but for the names in `file`. `-` reads stdin, and then brands have to come from arguments or `-f`. |
| `-resume file` | With `-watch`, start each log where the last run with the same `file` stopped, so nothing in between is missed. It's saved every 10 seconds and on stopping, and a missing file starts at the end of each log. Matches reported just before stopping can be reported again. |
| `-owned file` | With `-watch` or `-match`, the brands' other domains. Names under them are never reported. |
| `-o format` | `json` (default, one object per line), `pretty` (indented JSON), or `text` (aligned columns). |
| `-workers n` | Domains to analyze at once. Defaults to the number of CPUs, 16 with `-checks` or `-records`, or 8 with `-lookup`. |
| `-unordered` | Print results as they finish, instead of in input order. |
| `-timeout time` | Time allowed per domain. Defaults to 10s, 30s with `-checks dns` or `tls-probe`, and 10m with `-lookup`. With `-watch` or `-match`, the time for the whole run, unlimited by default. |
| `-rate n` | DNS lookups and web requests per second, or 0 for no limit. Defaults to 100. |
| `-resolver host` | DNS server to use instead of the system's, as `host` or `host:port`. Home routers often can't handle large responses, which then show as `unknown`. |

## Output

JSON holds everything. Text shows one row per domain, or per permutation, finding, record, or lookalike, depending on the flags, so it can only show one of those at a time. It's aligned in blocks of 1000 rows to bound memory. With `-watch` or `-match`, text is tab-separated and written as each match is found.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success, including stopping `-watch` |
| 1 | The input couldn't be read, or an analysis failed |
| 2 | Invalid flags |
| 130 | Interrupted with Ctrl-C, after printing the results so far |

The tool sets a garbage collection target of 400, which makes `-permute` about 40% faster for around 25 MB more memory. Set `GOGC` to override it.
