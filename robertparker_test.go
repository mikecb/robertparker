package robertparker_test

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"math"
	"math/rand/v2"
	"testing"

	"github.com/mikecb/robertparker"
)

var domains = []string{"appspot.com", "www.appspot.com", "www.google.com", "com", "δοκιμή.δοκιμή", "рф", "p1ai", "xn--p1ai", "foo.appspot.com", "1234.elb.amazonaws.com", "12345134123.azr.msnetanalyticsnet.textanalytics.net", "r20---sn-vgqsen7s.googlevideo.com", "a.b.c.d.alphabet.xyz", "d1y6jrbzotnyjg.cloudfront.net", "st14p04sa.guzzoni-apple.com.akadns.net", "1.2.hi.blob", "fake.test.txt", "test.google"}

func ExampleNewDomain() {
	for _, d := range domains {
		domain := robertparker.NewDomain(d)
		robertparker.Entropy(domain)
		out, _ := json.MarshalIndent(domain, "", "	")
		fmt.Println(string(out))
	}
	//Output:
	// {
	// 	"FQDN": "appspot.com",
	// 	"Suffix": "appspot.com",
	// 	"ICANN": false,
	// 	"Entropy": 0,
	// 	"Permutations": null
	// }
	// {
	// 	"FQDN": "appspot.com",
	// 	"Suffix": "appspot.com",
	// 	"ICANN": false,
	// 	"Entropy": 0,
	// 	"Permutations": null
	// }
	// {
	// 	"FQDN": "google.com",
	// 	"Suffix": "com",
	// 	"Secondary": "google",
	// 	"ICANN": true,
	// 	"Entropy": 1.9182958340544896,
	// 	"Permutations": null
	// }
	// {
	// 	"FQDN": "com",
	// 	"Suffix": "com",
	// 	"ICANN": true,
	// 	"Entropy": 0,
	// 	"Permutations": null
	// }
	// {
	// 	"FQDN": "δοκιμή.δοκιμή",
	// 	"Suffix": "xn--jxalpdlp",
	// 	"Secondary": "xn--jxalpdlp",
	// 	"ICANN": false,
	// 	"Entropy": 2.9182958340544896,
	// 	"Permutations": null
	// }
	// {
	// 	"FQDN": "рф",
	// 	"Suffix": "xn--p1ai",
	// 	"ICANN": true,
	// 	"Entropy": 0,
	// 	"Permutations": null
	// }
	// {
	// 	"FQDN": "p1ai",
	// 	"Suffix": "p1ai",
	// 	"ICANN": false,
	// 	"Entropy": 0,
	// 	"Permutations": null
	// }
	// {
	// 	"FQDN": "xn--p1ai",
	// 	"Suffix": "xn--p1ai",
	// 	"ICANN": true,
	// 	"Entropy": 0,
	// 	"Permutations": null
	// }
	// {
	// 	"FQDN": "foo.appspot.com",
	// 	"Suffix": "appspot.com",
	// 	"Secondary": "foo",
	// 	"ICANN": false,
	// 	"Entropy": 0.9182958340544896,
	// 	"Permutations": null
	// }
	// {
	// 	"FQDN": "1234.elb.amazonaws.com",
	// 	"Suffix": "1234.elb.amazonaws.com",
	// 	"ICANN": false,
	// 	"Entropy": 0,
	// 	"Permutations": null
	// }
	// {
	// 	"FQDN": "12345134123.azr.msnetanalyticsnet.textanalytics.net",
	// 	"Suffix": "net",
	// 	"Secondary": "textanalytics",
	// 	"Tertiary": [
	// 		"12345134123",
	// 		"azr",
	// 		"msnetanalyticsnet"
	// 	],
	// 	"ICANN": true,
	// 	"Entropy": 3.956273312105079,
	// 	"Permutations": null
	// }
	// {
	// 	"FQDN": "r20---sn-vgqsen7s.googlevideo.com",
	// 	"Suffix": "com",
	// 	"Secondary": "googlevideo",
	// 	"Tertiary": [
	// 		"r20---sn-vgqsen7s"
	// 	],
	// 	"ICANN": true,
	// 	"Entropy": 3.699513850319966,
	// 	"Permutations": null
	// }
	// {
	// 	"FQDN": "a.b.c.d.alphabet.xyz",
	// 	"Suffix": "xyz",
	// 	"Secondary": "alphabet",
	// 	"Tertiary": [
	// 		"a",
	// 		"b",
	// 		"c",
	// 		"d"
	// 	],
	// 	"ICANN": true,
	// 	"Entropy": 3.0220552088742,
	// 	"Permutations": null
	// }
	// {
	// 	"FQDN": "d1y6jrbzotnyjg.cloudfront.net",
	// 	"Suffix": "cloudfront.net",
	// 	"Secondary": "d1y6jrbzotnyjg",
	// 	"ICANN": false,
	// 	"Entropy": 3.521640636343319,
	// 	"Permutations": null
	// }
	// {
	// 	"FQDN": "st14p04sa.guzzoni-apple.com.akadns.net",
	// 	"Suffix": "akadns.net",
	// 	"Secondary": "com",
	// 	"Tertiary": [
	// 		"st14p04sa",
	// 		"guzzoni-apple"
	// 	],
	// 	"ICANN": false,
	// 	"Entropy": 4.053660689688185,
	// 	"Permutations": null
	// }
	// {
	// 	"FQDN": "1.2.hi.blob",
	// 	"Suffix": "blob",
	// 	"Secondary": "hi",
	// 	"Tertiary": [
	// 		"1",
	// 		"2"
	// 	],
	// 	"ICANN": false,
	// 	"Entropy": 2,
	// 	"Permutations": null
	// }
	// {
	// 	"FQDN": "fake.test.txt",
	// 	"Suffix": "txt",
	// 	"Secondary": "test",
	// 	"Tertiary": [
	// 		"fake"
	// 	],
	// 	"ICANN": false,
	// 	"Entropy": 2.5,
	// 	"Permutations": null
	// }
	// {
	// 	"FQDN": "test.google",
	// 	"Suffix": "google",
	// 	"Secondary": "test",
	// 	"ICANN": true,
	// 	"Entropy": 1.5,
	// 	"Permutations": null
	// }

}

func TestNewDomainNormalizes(t *testing.T) {
	for _, s := range []string{"WWW.Google.COM", "google.com.", " google.com\n"} {
		d := robertparker.NewDomain(s)
		if d.FQDN != "google.com" || d.Suffix != "com" || d.Secondary != "google" || !d.ICANN {
			t.Errorf("NewDomain(%q) = %+v, want google.com split as com/google", s, *d)
		}
		if len(robertparker.Permute(d)) == 0 {
			t.Errorf("NewDomain(%q): no permutations", s)
		}
	}
}

func TestDomainMarshalsWithJSONv2(t *testing.T) {
	for _, s := range domains {
		d := robertparker.NewDomain(s)
		robertparker.Entropy(d)
		robertparker.Permute(d)
		if d.Permutations == nil {
			d.Permutations = []robertparker.Permutation{} // v2 writes nil as [], where v1 writes null.
		}
		got, err := jsonv2.Marshal(d)
		if err != nil {
			t.Errorf("%s: %v", s, err)
			continue
		}
		want, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Errorf("%s: v2 output differs from v1:\n%s\n%s", s, got, want)
		}
	}
}

func TestEntropyZeroIsUnsigned(t *testing.T) {
	for _, s := range []string{"com", "appspot.com", "a.com", "aaaa.com"} {
		if e := robertparker.Entropy(robertparker.NewDomain(s)); e != 0 || math.Signbit(e) {
			t.Errorf("Entropy(%s) = %v, want unsigned 0", s, e)
		}
	}
}

func ExampleLevenshtein() {
	d := robertparker.Levenshtein("δοκιμή.δοκιμή", "δδοκιμή.δοκιμή")
	e := robertparker.Levenshtein("δοκιμή.δοκιμή", "δοκιμή.δοκιμή")
	fmt.Printf("%v %v", d, e)
	//Output: 1 0
}

// fullLevenshtein is the textbook edit distance, with the whole table, to check Levenshtein against.
func fullLevenshtein(s1, s2 string) int {
	a, b := []rune(s1), []rune(s2)
	d := make([][]int, len(a)+1)
	for i := range d {
		d[i] = make([]int, len(b)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
		}
	}
	return d[len(a)][len(b)]
}

func TestLevenshtein(t *testing.T) {
	letters := []rune("abcdeπσ.-")
	random := rand.New(rand.NewPCG(1, 2))
	word := func(n int) string {
		r := make([]rune, n)
		for i := range r {
			r[i] = letters[random.IntN(len(letters))]
		}
		return string(r)
	}
	pairs := [][2]string{{"", ""}, {"", "abc"}, {"abc", ""}, {"kitten", "sitting"}, {"paypal", "paypa1"}, {"paypal", "apypal"}}
	for range 2000 {
		// Up to 100 characters, so some are past what fits on the stack.
		pairs = append(pairs, [2]string{word(random.IntN(100)), word(random.IntN(100))})
	}
	for _, p := range pairs {
		if got, want := robertparker.Levenshtein(p[0], p[1]), fullLevenshtein(p[0], p[1]); got != want {
			t.Errorf("Levenshtein(%q, %q) = %d, want %d", p[0], p[1], got, want)
		}
	}
}

// func ExampleEntropy() {
// 	for _, domain := range d {
// 		dom := robertparker.SplitDomain(domain)
// 		doment := robertparker.Entropy(dom)
// 		fmt.Printf("%.3f\n", doment)
// 	}
// 	//Output:
// 	//-0.000
// 	//2.918
// 	//-0.000
// 	//-0.000
// 	//-0.000
// 	//0.918
// 	//2.000
// 	//3.956
// 	//3.700
// 	//3.022
// 	//3.522
// 	//4.131
// 	//2.000
// 	//2.500
// 	//1.500
//
// }
