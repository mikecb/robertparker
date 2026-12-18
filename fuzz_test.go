package robertparker

import (
	"encoding/binary"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// The fuzz targets below feed arbitrary bytes to the parsers that read what
// other machines send: DNS replies, DNSSEC records, TLS handshakes, RDAP
// responses, certificate log tiles and the text of mail records. Any server
// on the path can send anything, so none of them may panic, hang or return
// both a value and a failure. As ordinary tests they run their seeds. To
// search for new inputs:
//
//	go test -run '^$' -fuzz FuzzReadName -fuzztime 1m

// FuzzReadName checks name decompression, where a pointer can lead anywhere
// in the message, including back to itself.
func FuzzReadName(f *testing.F) {
	f.Add([]byte("\x07example\x03com\x00"), []byte("\x03www\xc0\x00rest"))
	f.Add([]byte("\xc0\x00"), []byte("\xc0\x00"))
	f.Add([]byte("\x01a\xc0\x00"), []byte("\xc0\x00"))
	f.Add([]byte{}, []byte("\x05first\x2elast\x00"))
	f.Add([]byte("\x00"), []byte("\x40x\x00"))
	f.Fuzz(func(t *testing.T, message, data []byte) {
		name, rest, err := readName(message, data)
		if err != nil {
			if name != "" || rest != nil {
				t.Fatalf("readName returned %q and %d bytes with the error %v", name, len(rest), err)
			}
			return
		}
		if !strings.HasSuffix(name, ".") {
			t.Fatalf("name %q does not end in a dot", name)
		}
		if len(rest) >= len(data) {
			t.Fatalf("a name was read but %d of %d bytes remain", len(rest), len(data))
		}
		parseSOA(message, data)
	})
}

// fuzzReply turns raw into something parseReply will look inside: its ID is
// taken from the bytes themselves, so only the rest has to be right.
func fuzzReplyID(raw []byte) uint16 {
	if len(raw) < 2 {
		return 0
	}
	return binary.BigEndian.Uint16(raw)
}

// FuzzParseReply checks a whole DNS reply, as a resolver or an authoritative
// server would send it.
func FuzzParseReply(f *testing.F) {
	name := dnsmessage.MustNewName("example.com.")
	for _, code := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeSOA, dnsmessage.TypeTXT} {
		builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, Response: true, Authoritative: true})
		builder.EnableCompression()
		builder.StartQuestions()
		builder.Question(dnsmessage.Question{Name: name, Type: code, Class: dnsmessage.ClassINET})
		builder.StartAnswers()
		header := dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 300}
		builder.AResource(header, dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}})
		builder.TXTResource(header, dnsmessage.TXTResource{TXT: []string{"v=spf1 -all"}})
		builder.StartAuthorities()
		builder.SOAResource(header, dnsmessage.SOAResource{
			NS: dnsmessage.MustNewName("ns.example.com."), MBox: dnsmessage.MustNewName("hostmaster.example.com."),
			Serial: 1, Refresh: 2, Retry: 3, Expire: 4, MinTTL: 5,
		})
		reply, err := builder.Finish()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(reply, uint16(code))
	}
	query, _, err := buildQuery(name, dnsmessage.TypeA, true, true)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(query, uint16(dnsmessage.TypeA))
	f.Add([]byte{}, uint16(0))
	f.Fuzz(func(t *testing.T, raw []byte, code uint16) {
		parseReply(raw, fuzzReplyID(raw), name, dnsmessage.Type(code))
	})
}

// FuzzDNSSECRecords checks the record data a DNSSEC chain is built from.
func FuzzDNSSECRecords(f *testing.F) {
	rrsig := append([]byte{0, 1, 13, 2, 0, 0, 1, 44, 0x70, 0, 0, 0, 0x60, 0, 0, 0, 0x12, 0x34}, "\x07example\x03com\x00signature-bytes"...)
	f.Add(rrsig)
	f.Add([]byte{0x12, 0x34, 13, 2, 0xde, 0xad, 0xbe, 0xef})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if sig, ok := parseRRSIG(data); !ok && (sig.signer != "" || sig.value != nil) {
			t.Fatalf("parseRRSIG failed but returned %+v", sig)
		}
		parseDSData(data)
		parseDS(string(data))
		parseDNSKEY(string(data))
	})
}

// FuzzParseServerHello checks the one TLS message read by hand.
func FuzzParseServerHello(f *testing.F) {
	hello := make([]byte, 0, 80)
	hello = append(hello, 3, 3)                    // legacy version
	hello = append(hello, make([]byte, 32)...)     // random
	hello = append(hello, 0)                       // session ID length
	hello = append(hello, 0x13, 0x01, 0)           // suite, compression
	hello = append(hello, 0, 6, 0, 43, 0, 2, 3, 4) // supported_versions: TLS 1.3
	f.Add(hello)
	f.Add(hello[:38])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, body []byte) {
		if parsed, err := parseServerHello(body); err != nil && parsed != nil {
			t.Fatalf("parseServerHello returned %+v with the error %v", parsed, err)
		}
	})
}

// FuzzParseRDAP checks a registry's answer about a domain.
func FuzzParseRDAP(f *testing.F) {
	f.Add([]byte(`{"ldhName":"EXAMPLE.COM","status":["client transfer prohibited"],"nameservers":[{"ldhName":"NS1.EXAMPLE.COM"}],"secureDNS":{"delegationSigned":true,"dsData":[{"keyTag":1,"algorithm":13,"digestType":2,"digest":"AB"}]},"events":[{"eventAction":"expiration","eventDate":"2027-01-01T00:00:00Z"}],"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Registrar"]]]}]}`))
	f.Add([]byte(`{"nameservers":null,"secureDNS":{"dsData":[null]},"events":[{}],"entities":[{"vcardArray":["vcard",[[1,2],[]]]}]}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, body []byte) {
		if parsed, err := parseRDAP(body); err != nil && parsed != nil {
			t.Fatalf("parseRDAP returned %+v with the error %v", parsed, err)
		}
	})
}

// FuzzCertificateLog checks what a certificate transparency log serves.
func FuzzCertificateLog(f *testing.F) {
	f.Add([]byte("example.test/log\n123\nhash\n\n— sig\n"))
	f.Add([]byte("{\"sans\":[\"example.com\",\"*.example.com\"],\"not_after\":\"2027-01-01T00:00:00Z\"}\n{bad\n\n"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, body []byte) {
		if size, err := checkpointSize(body); err == nil && size < 0 {
			t.Fatalf("checkpointSize accepted a negative size %d", size)
		}
		entries, bad := parseNamesTile(body, CTLog{Name: "fuzz", URL: "https://log.test"})
		if bad < 0 || bad > len(entries) {
			t.Fatalf("%d bad entries out of %d", bad, len(entries))
		}
	})
}

// FuzzMailRecords checks the text records a domain publishes for mail.
func FuzzMailRecords(f *testing.F) {
	for _, s := range []string{
		"v=spf1 ip4:192.0.2.0/24 include:_spf.example.com a:mail.example.com/24//64 -all",
		"v=DMARC1; p=reject; rua=mailto:d@example.com; pct=100",
		"v=STSv1; id=1;; =x; v=again",
		"exists:%{ir}.%{l1r+-}._spf.%{d}", "ip6:::1/129", "redirect=", "+", "",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, record string) {
		version, tags := parseTags(record)
		if version != "" && tags["v"] != version {
			t.Fatalf("parseTags(%q) gave version %q but v=%q", record, version, tags["v"])
		}
		for _, term := range strings.Fields(record) {
			parseSPFTerm(term)
		}
	})
}
