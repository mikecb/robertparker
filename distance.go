package robertparker

//Distance functions that compute the distance between two strings.

// levenshteinStack is how many characters Levenshtein handles without allocating, which covers any DNS label.
const levenshteinStack = 64

// Levenshtein computes the edit distance between two domain strings, counting Unicode characters rather than bytes.
//
// It's called for every word of every name that BrandMatcher sees, so it keeps two rows of the table rather than all of
// it, and keeps them on the stack for strings as long as a label.
func Levenshtein(s1, s2 string) int {
	var buf1, buf2 [levenshteinStack]rune
	long, short := appendRunes(buf1[:0], s1), appendRunes(buf2[:0], s2)
	if len(long) < len(short) {
		long, short = short, long // The distance is the same either way, and the rows are only as long as short.
	}
	var rows [2][levenshteinStack + 1]int
	prev, cur := rows[0][:], rows[1][:]
	if len(short)+1 > len(prev) {
		prev, cur = make([]int, len(short)+1), make([]int, len(short)+1)
	}
	prev, cur = prev[:len(short)+1], cur[:len(short)+1]
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(long); i++ {
		cur[0] = i
		for j := 1; j <= len(short); j++ {
			substitute := prev[j-1]
			if long[i-1] != short[j-1] {
				substitute++
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, substitute)
		}
		prev, cur = cur, prev
	}
	return prev[len(short)]
}

// appendRunes appends the characters of s to buf.
func appendRunes(buf []rune, s string) []rune {
	for _, r := range s {
		buf = append(buf, r)
	}
	return buf
}
