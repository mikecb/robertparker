# Lookalikes

There are two ways to find domains that imitate yours:

- **Typos** (`-lookup`): generate permutations of a domain and see which exist. Good for finding squatters and deciding what to register defensively.
- **Brand matching** (`-watch`, `-match`): take names that really exist, from certificate logs or a list, and ask whether they imitate a brand. This is what finds phishing, which rarely looks like a typo: `Permute` could generate only 0.1% of phishing domains naming a major brand in the [evaluation](lookalike-evaluation.md).

Neither one visits a lookalike. They use DNS and RDAP only, since a request could be malicious, and would tell the owner someone's looking.

## Permutations

`Permute` changes only the registrable label: `google` in `www.google.com`, or `foo` in `bar.foo.appspot.com`. Subdomains are dropped. Results are valid IDNA2008, deduplicated, and in a fixed order. Each `Permutation` has a `Fuzzer`, a `Domain` in Unicode, and its `ASCII` form.

| Fuzzer | Example for `example.com` |
| --- | --- |
| `addition` | `examplea.com` |
| `bitsquatting` | `dxample.com` |
| `homoglyph` | `еxample.com` (Cyrillic е), `examp1e.com` |
| `hyphenation` | `exam-ple.com` |
| `insertion` | `exsample.com` |
| `omission` | `exmple.com` |
| `repetition` | `exaample.com` |
| `replacement` | `exanple.com` |
| `subdomain` | `exam.ple.com` |
| `transposition` | `exmaple.com` |
| `vowel-swap` | `exomple.com` |
| `tld-swap` | `example.net` (ICANN domains only) |

`example.com` has 210 permutations.

## Lookup

`LookalikeAnalyzer(resolver, limiter)` looks up each permutation and keeps the ones that exist in `d.Lookalikes`, with their `Addresses`, `NameServers`, and `MailServers`. `SharedNameServers` means it uses the exact same name servers as the original, so it's probably the same owner. `BrokenDNS` means it's registered but its name servers don't answer.

Suffixes that answer for every name are detected with a random name, so they don't make everything look registered. Lookups that time out are counted in `d.LookupFailures` rather than guessed at.

Expect a lot for a well-known brand, mostly defensive registrations and parking pages. A lookalike exists, which doesn't make it malicious.

## Ranking

`RegistrationAnalyzer(source, now)` runs after the lookup, compares each lookalike's registration with the original's, and sorts the most suspicious first. Each lookalike gets a `Registrar`, `Registered` date, and a `Suspicion` with `Reasons`.

| Sign | Points |
| --- | --- |
| Registered in the last year | 2 |
| Different registrar from the original | 1 |
| Can receive mail | 1 |

3 or more is `high`, 2 is `medium`, and less is `low`. Sharing the original's name servers makes it `low` regardless. `unknown` means there was nothing to compare: a registry with no RDAP server (including `.io`, `.co`, `.de`, and `.us`), a private suffix, or a failed lookup.

This is a way to sort, not proof. Real phishing was about three times as likely as ordinary lookalikes to rate `high`, but most still didn't. See the [evaluation](lookalike-evaluation.md#how-the-ranking-does).

`RDAP` is the built-in `RegistrationSource`. It uses IANA's list of servers, at up to 10 requests a second per server.

## Brand matching

```go
matcher := robertparker.NewBrandMatcher([]string{"paypal.com"}, []string{"paypalobjects.com"})
reader := &robertparker.CTReader{}
for r := range matcher.Find(ctx, reader.Names, nil, 8) {
	fmt.Println(r.Match.Brand, r.Match.Fuzzer, r.Match.ASCII)
}
```

`Find` reads names from a `NameSource` (`CTReader.Names` follows certificate logs, `NamesFrom` reads a list) and reports each brand and registrable domain once. The first kind that fits is used:

| Kind | Example | Meaning |
| --- | --- | --- |
| `other-suffix` | `paypal.xyz` | The same name on another suffix |
| `brand-domain` | `paypal.com.example.net` | The whole brand domain in a subdomain |
| `homoglyph` | `paypa1.com`, `pay-pal.com` | Reads the same, with lookalike characters or hyphens |
| `typo` | `secure-paypall.com` | One edit from the brand, or two for 9 letters or more |
| `word` | `paypal-login.com` | The brand is a word of a longer name |
| `embedded` | `paypalsecure.com` | The brand runs into a longer word |
| `subdomain` | `paypal.example.net` | The brand is a word of a subdomain |

To keep false matches down, typos need a brand of at least 5 letters and the same first letter, and `embedded` needs at least 6, so `apple` doesn't match `pineapple`. Brands that are common words, like `office` or `booking`, still match a lot, so it's worth leaving them out.

The second argument lists the brands' other domains, since otherwise `amazon.com` matches all of `amazonaws.com`. Names under a brand or its domains never match. Names under private suffixes do, since anyone can register `paypal-login.vercel.app`.

`CTReader` follows the current logs on Chrome's list that publish [names tiles](https://github.com/FiloSottile/sunlight/blob/main/names-tiles.md), which hold just the names, at under 5% of the size of full entries. They held 97% of a sample of certificates from other tiled logs. It doesn't verify log signatures or proofs.

It starts at the end of each log, unless `Resume` gives a place to start, and checks the list daily for new logs. A log stops being followed a day after its interval ends, when it can't get new certificates, or if a file it should have is missing for 10 minutes. A log that stopped is followed again, from its end, if the next list still has it and it publishes names tiles again.

To start again where it stopped, set `Checkpoint`, which is told how far each log has been dealt with: every name before that point has had its `Sighting.Done` called. `Find` calls `Done` once all of a name's matches have been received from its channel, so a position saved after writing out what was received misses nothing. Some names after it may be sent again.

Pass `BrandRanker.Rank` to `Find` to rank matches as above. Names that don't exist in DNS are `low`, which matters: `.ph` answers for every name, and about half of what the logs showed in the evaluation was never registered. Names under private suffixes are `unknown`.

A match is a name to look at, nothing more. Logs only show names with certificates, and shops and tools that really do work with a brand match too.
