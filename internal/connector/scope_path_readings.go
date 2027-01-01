package connector

import "strings"

// Path readings (USK-1131): the transforms an upstream server may apply
// to a request path before it routes on it. A path_prefix rule is judged
// against every combination of them (see scope_path.go); the wire path
// itself is never rewritten.
//
// The axes, applied in this order to one string:
//
//	A  percent-decode once: A1 every valid %XX, A2 every one except %2F /
//	   %2f (kept as written). Invalid escapes stay literal, as in
//	   envelope.LenientDecodePath. Decoding is never repeated, so a
//	   double-encoded path reads as its single-decoded form only.
//	B  B1 keep "\", B2 read "\" as "/".
//	C  C1 keep, C2 drop each segment's ";..." parameters (up to the next
//	   "/"), as Tomcat does.
//	D  D1 remove dot-segments (RFC 3986 §5.2.4, never above the root),
//	   D2 collapse runs of "/" then remove dot-segments, D3 remove
//	   dot-segments then collapse runs of "/".
//
// A runs first so a decoded "%2e", "%5C" or "%3B" flows through B, C and
// D; C runs before D so "..;" becomes "..". 2×2×2×3 = 24 readings, in a
// fixed order: reading i of a path is always paired with reading i of a
// prefix (the same transforms on both sides).
//
// Cost: each reading is at most one copy of the path, so a prepared path
// (ScopePath) holds at most 24×len(path) bytes, an absolute-form path
// seeded both ways included — bounded by the HTTP/1 request-line cap
// (4 MiB) and the HTTP/2 header-list cap. The readings are computed once
// per ScopePath, and the live step, the transparent listener's pre-dial
// name gates (HTTP/1 and h2c) and the resend / fuzz checks build one
// ScopePath per request for all of its legs. Every
// transform is linear, and one that changes nothing returns its input
// without allocating.

// numPathReadings is the number of readings of one path.
const numPathReadings = 24

// pathReadings fills out with the 24 readings of s in the fixed order.
// When prefix is true, s is a rule's path_prefix: its text after the last
// "/" is a partial segment, so C and dot-segment removal apply only to
// the complete segments before it (deny "/a;b" must not read as "/a").
func pathReadings(s string, prefix bool, out *[numPathReadings]string) {
	pathReadingsSeeded(s, s, prefix, out)
}

// pathReadingsSeeded is pathReadings with the readings that read "\" as
// "/" (axis B2) taken from sBS instead of s; every other
// reading is taken from s. Each reading is computed once.
func pathReadingsSeeded(s, sBS string, prefix bool, out *[numPathReadings]string) {
	a1 := decodePathOnce(s, false)
	a2 := decodePathOnce(s, true)
	b1, b2 := a1, a2
	if sBS != s {
		b1 = decodePathOnce(sBS, false)
		b2 = decodePathOnce(sBS, true)
	}
	readingsB(a1, b1, prefix, out[0:12])
	if a2 == a1 && b2 == b1 {
		copy(out[12:24], out[0:12])
	} else {
		readingsB(a2, b2, prefix, out[12:24])
	}
}

// readingsB fills out (12 entries) with the B, C and D readings: B1 of s,
// B2 of sBS.
func readingsB(s, sBS string, prefix bool, out []string) {
	readingsC(s, prefix, out[0:6])
	if b2 := backslashToSlash(sBS); b2 == s {
		copy(out[6:12], out[0:6])
	} else {
		readingsC(b2, prefix, out[6:12])
	}
}

// readingsC fills out (6 entries) with the C and D readings of s.
func readingsC(s string, prefix bool, out []string) {
	head, tail := s, ""
	if prefix {
		i := strings.LastIndexByte(s, '/')
		head, tail = s[:i+1], s[i+1:]
	}
	readingsD(head, tail, out[0:3])
	if c2 := stripSegmentParams(head); c2 == head {
		copy(out[3:6], out[0:3])
	} else {
		readingsD(c2, tail, out[3:6])
	}
}

// readingsD fills out (3 entries) with the D readings of s, each followed
// by tail.
func readingsD(s, tail string, out []string) {
	d1 := removeDotSegments(s)
	out[0] = d1 + tail
	out[1] = removeDotSegments(collapseSlashes(s)) + tail
	out[2] = collapseSlashes(d1) + tail
}

// decodePathOnce decodes every valid %XX escape in s once; with keepSlash
// an escape that decodes to "/" is kept as written.
func decodePathOnce(s string, keepSlash bool) string {
	if strings.IndexByte(s, '%') < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' && i+2 < len(s) {
			hi, ok1 := unhexByte(s[i+1])
			lo, ok2 := unhexByte(s[i+2])
			if ok1 && ok2 && !(keepSlash && hi<<4|lo == '/') {
				b.WriteByte(hi<<4 | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

func unhexByte(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// backslashToSlash reads every "\" as "/".
func backslashToSlash(s string) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	return strings.ReplaceAll(s, `\`, "/")
}

// stripSegmentParams drops each segment's ";..." up to the next "/".
func stripSegmentParams(s string) string {
	if strings.IndexByte(s, ';') < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] != ';' {
			b.WriteByte(s[i])
			i++
			continue
		}
		j := strings.IndexByte(s[i:], '/')
		if j < 0 {
			break
		}
		i += j
	}
	return b.String()
}

// collapseSlashes replaces every run of "/" with one "/".
func collapseSlashes(s string) string {
	if !strings.Contains(s, "//") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '/' && i > 0 && s[i-1] == '/' {
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// removeDotSegments is RFC 3986 §5.2.4 remove_dot_segments, written over
// indexes so that it stays linear on long inputs. A ".." at the root is
// dropped, never climbing above it. Empty segments are kept.
func removeDotSegments(s string) string {
	if !strings.Contains(s, ".") {
		return s
	}
	out := make([]byte, 0, len(s))
	i, n := 0, len(s)
	for i < n {
		rest := s[i:]
		switch {
		// A: a leading "../" or "./".
		case strings.HasPrefix(rest, "../"):
			i += 3
		case strings.HasPrefix(rest, "./"):
			i += 2
		// B: "/./" or a final "/." becomes "/".
		case strings.HasPrefix(rest, "/./"):
			i += 2
		case rest == "/.":
			out = append(out, '/')
			i = n
		// C: "/../" or a final "/.." becomes "/" and drops the last
		// output segment.
		case strings.HasPrefix(rest, "/../"):
			out = dropLastSegment(out)
			i += 3
		case rest == "/..":
			out = append(dropLastSegment(out), '/')
			i = n
		// D: a lone "." or "..".
		case rest == "." || rest == "..":
			i = n
		// E: move the first segment (with its leading "/") to the output.
		default:
			j := i
			if s[j] == '/' {
				j++
			}
			if k := strings.IndexByte(s[j:], '/'); k >= 0 {
				j += k
			} else {
				j = n
			}
			out = append(out, s[i:j]...)
			i = j
		}
	}
	return string(out)
}

// dropLastSegment removes the last segment of out and its preceding "/".
func dropLastSegment(out []byte) []byte {
	for k := len(out) - 1; k >= 0; k-- {
		if out[k] == '/' {
			return out[:k]
		}
	}
	return out[:0]
}
