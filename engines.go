package main

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

func runInspect(path string) (*Report, error) {
	data, err := loadFile(path)
	if err != nil {
		return nil, err
	}
	r := newReport("Inspect File", path)
	st, _ := os.Stat(path)
	r.AddHL("Type", identify(data))
	r.AddRaw("Size", humanBytes(float64(len(data)))+"  ("+groupDigits(int64(len(data)))+" bytes)", float64(len(data)), "bytes", false)
	r.Add("Modified", st.ModTime().Format("2006-01-02 15:04:05"))
	r.Add("Permissions", st.Mode().String())
	m5, s1, s2 := md5.Sum(data), sha1.Sum(data), sha256.Sum256(data)
	r.Add("MD5", hex.EncodeToString(m5[:]))
	r.Add("SHA-1", hex.EncodeToString(s1[:]))
	r.Add("SHA-256", hex.EncodeToString(s2[:]))
	e := shannonEntropy(data)
	r.AddRaw("Entropy", fmt.Sprintf("%s %.4f bits/byte — %s", entropyBar(e), e, entropyVerdict(e)), e, "bpb", false)
	nulls, printable := 0, 0
	for _, c := range data {
		if c == 0 {
			nulls++
		}
		if c >= 0x20 && c < 0x7f || c == '\n' || c == '\r' || c == '\t' {
			printable++
		}
	}
	if len(data) > 0 {
		r.Add("Printable", fmt.Sprintf("%.1f%%", float64(printable)/float64(len(data))*100))
		r.Add("Null bytes", fmt.Sprintf("%.1f%%", float64(nulls)/float64(len(data))*100))
	}
	if crlf := bytes.Count(data, []byte("\r\n")); crlf > 0 || bytes.Count(data, []byte("\n")) > 0 {
		lf := bytes.Count(data, []byte("\n"))
		if printable*10 > len(data)*9 {
			r.Add("Lines", fmt.Sprintf("%s (%s)", groupDigits(int64(lf)), map[bool]string{true: "CRLF", false: "LF"}[crlf*2 > lf]))
		}
	}
	embedded := carveFiles(data)
	if len(embedded) > 0 && embedded[0].off == 0 {
		embedded = embedded[1:]
	}
	if len(embedded) > 0 {
		var names []string
		for i, s := range embedded {
			if i >= 6 {
				names = append(names, fmt.Sprintf("+%d more", len(embedded)-6))
				break
			}
			names = append(names, fmt.Sprintf("%s @0x%x", s.sig.name, s.off))
		}
		r.Add("Embedded", strings.Join(names, ", "))
	}
	r.Body = plainDump(data[:min(len(data), 256)], 0, 16)
	if len(data) > 256 {
		r.Body += fmt.Sprintf("\n… %s more bytes (use Hex Viewer)", groupDigits(int64(len(data)-256)))
	}
	r.Copy = hex.EncodeToString(s2[:])
	return r, nil
}

type pattern struct {
	bytes []byte
	mask  []bool // true = must match
	desc  string
}

// parseHexPattern accepts "4d 5a ?? 00" where ?? is a wildcard byte.
func parseHexPattern(s string) (pattern, error) {
	toks := strings.Fields(strings.NewReplacer(",", " ", "0x", "", "0X", "").Replace(s))
	if len(toks) == 1 && len(toks[0]) > 2 {
		var split []string
		t := toks[0]
		if len(t)%2 == 1 {
			return pattern{}, errors.New("hex pattern has an odd number of digits")
		}
		for i := 0; i < len(t); i += 2 {
			split = append(split, t[i:i+2])
		}
		toks = split
	}
	var p pattern
	for _, t := range toks {
		if t == "??" || t == "?" || t == "**" {
			p.bytes = append(p.bytes, 0)
			p.mask = append(p.mask, false)
			continue
		}
		v, err := strconv.ParseUint(t, 16, 8)
		if err != nil {
			return pattern{}, fmt.Errorf("invalid hex byte %q", t)
		}
		p.bytes = append(p.bytes, byte(v))
		p.mask = append(p.mask, true)
	}
	if len(p.bytes) == 0 {
		return pattern{}, errors.New("empty pattern")
	}
	p.desc = "hex " + s
	return p, nil
}

func textPattern(s string, utf16le bool) pattern {
	b := []byte(s)
	desc := fmt.Sprintf("text %q", s)
	if utf16le {
		b = nil
		for _, u := range utf16.Encode([]rune(s)) {
			b = append(b, byte(u), byte(u>>8))
		}
		desc = fmt.Sprintf("UTF-16LE %q", s)
	}
	mask := make([]bool, len(b))
	for i := range mask {
		mask[i] = true
	}
	return pattern{b, mask, desc}
}

func findAll(data []byte, p pattern, limit int) []int {
	var out []int
	exact := true
	for _, m := range p.mask {
		if !m {
			exact = false
		}
	}
	if exact {
		off := 0
		for len(out) < limit {
			i := bytes.Index(data[off:], p.bytes)
			if i < 0 {
				break
			}
			out = append(out, off+i)
			off += i + 1
		}
		return out
	}
	first := -1
	for i, m := range p.mask {
		if m {
			first = i
			break
		}
	}
	for i := 0; i+len(p.bytes) <= len(data) && len(out) < limit; i++ {
		if first >= 0 && data[i+first] != p.bytes[first] {
			continue
		}
		ok := true
		for j, m := range p.mask {
			if m && data[i+j] != p.bytes[j] {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, i)
		}
	}
	return out
}

// byteReader hands the regular expression one byte at a time, so \\xff in a
// pattern means the byte FF and not a UTF-8 character.
type byteReader struct {
	data []byte
	pos  int
}

func (b *byteReader) ReadRune() (rune, int, error) {
	if b.pos >= len(b.data) {
		return 0, 0, io.EOF
	}
	b.pos++
	return rune(b.data[b.pos-1]), 1, nil
}

// bytePattern spells characters outside ASCII as the bytes they have in a file.
func bytePattern(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteRune(rune(s[i]))
	}
	return b.String()
}

// latin makes one character of every byte, so a preview keeps its length.
func latin(b []byte) string { return bytePattern(string(b)) }

func findRegex(re *regexp.Regexp, data []byte, limit int) [][2]int {
	var out [][2]int
	for off := 0; off < len(data) && len(out) < limit; {
		m := re.FindReaderIndex(&byteReader{data, off})
		if m == nil {
			break
		}
		if m[1] == m[0] { // an empty match says nothing
			off += m[0] + 1
			continue
		}
		out = append(out, [2]int{off + m[0], off + m[1]})
		off += m[1]
	}
	return out
}

func runSearch(path string, p pattern, regex string) (*Report, error) {
	data, err := loadFile(path)
	if err != nil {
		return nil, err
	}
	const limit = 1000
	var hits []int
	var lens []int
	desc := p.desc
	if regex != "" {
		re, err := regexp.Compile(bytePattern(regex))
		if err != nil {
			return nil, fmt.Errorf("invalid regex: %v", err)
		}
		desc = "regex " + regex
		for _, m := range findRegex(re, data, limit) {
			hits = append(hits, m[0])
			lens = append(lens, m[1]-m[0])
		}
	} else {
		hits = findAll(data, p, limit)
		for range hits {
			lens = append(lens, len(p.bytes))
		}
	}
	r := newReport("Search", path)
	r.Add("Pattern", desc)
	r.AddRaw("Matches", groupDigits(int64(len(hits))), float64(len(hits)), "", true)
	var rows [][]string
	for i, off := range hits {
		ctxStart := max(0, off-4)
		ctxEnd := min(len(data), off+min(lens[i], 64)+8)
		snippet := data[ctxStart:ctxEnd]
		var hx strings.Builder
		for k, c := range snippet {
			s := fmt.Sprintf("%02x", c)
			if ctxStart+k >= off && ctxStart+k < off+lens[i] {
				s = color(s, cRed+cBold)
			} else {
				s = color(s, cDim)
			}
			hx.WriteString(s + " ")
		}
		asc := strings.Map(func(r rune) rune {
			if r >= 0x20 && r < 0x7f {
				return r
			}
			return '.'
		}, latin(data[off:min(len(data), off+max(min(lens[i], 64), 16))]))
		rows = append(rows, []string{strconv.Itoa(i + 1), fmt.Sprintf("0x%08x", off), groupDigits(int64(off)), hx.String(), trunc(asc, 24)})
	}
	if len(rows) > 0 {
		r.SetLong([]string{"#", "Offset (hex)", "Offset", "Context", "ASCII"}, rows, 200)
	}
	if len(hits) >= limit {
		r.Note(fmt.Sprintf("Stopped after %d matches.", limit))
	}
	var all []string
	for _, h := range hits {
		all = append(all, fmt.Sprintf("0x%x", h))
	}
	r.Copy = strings.Join(all, "\n")
	return r, nil
}

type foundString struct {
	off  int
	text string
	wide bool
	tag  string
}

var iocRules = []struct {
	tag string
	re  *regexp.Regexp
}{
	{"URL", regexp.MustCompile(`(?i)\b(?:https?|ftp|wss?)://[^\s"'<>]{4,}`)},
	{"EMAIL", regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)},
	{"IPv4", regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)},
	{"REGKEY", regexp.MustCompile(`(?i)\b(?:HKEY_[A-Z_]+|HKLM|HKCU|SOFTWARE\\Microsoft)\\`)},
	{"WINPATH", regexp.MustCompile(`(?i)\b[A-Z]:\\[^\s"*?<>|]{3,}`)},
	{"UNIXPATH", regexp.MustCompile(`(?:^|\s)/(?:etc|bin|usr|tmp|var|home|root|dev|proc|opt|lib)/[\w./-]+`)},
	{"DOMAIN", regexp.MustCompile(`(?i)\b[a-z0-9-]{2,}\.(?:com|net|org|io|ru|cn|xyz|top|info|biz|onion|gov|edu|co|me|tk)\b`)},
	{"BASE64", regexp.MustCompile(`^[A-Za-z0-9+/]{24,}={0,2}$`)},
	{"CRYPTO", regexp.MustCompile(`(?i)\b(?:password|passwd|secret|api[_-]?key|token|private key|BEGIN [A-Z ]*KEY)\b`)},
}

func tagString(s string) string {
	for _, r := range iocRules {
		if r.re.MatchString(s) {
			return r.tag
		}
	}
	return ""
}

func extractStrings(data []byte, minLen int, wide bool) []foundString {
	var out []foundString
	isPrint := func(c byte) bool { return c >= 0x20 && c < 0x7f || c == '\t' }
	start := -1
	for i := 0; i <= len(data); i++ {
		if i < len(data) && isPrint(data[i]) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= minLen {
			s := string(data[start:i])
			out = append(out, foundString{off: start, text: s})
		}
		start = -1
	}
	if wide {
		for align := 0; align < 2; align++ {
			start = -1
			var buf []rune
			for i := align; i+1 <= len(data); i += 2 {
				if i+1 < len(data) && isPrint(data[i]) && data[i+1] == 0 {
					if start < 0 {
						start = i
					}
					buf = append(buf, rune(data[i]))
					continue
				}
				if start >= 0 && len(buf) >= minLen {
					out = append(out, foundString{off: start, text: string(buf), wide: true})
				}
				start, buf = -1, nil
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].off < out[j].off })
	for i := range out {
		out[i].tag = tagString(out[i].text)
	}
	return out
}

func runStrings(path string, minLen int, wide, onlyTagged bool, grep string) (*Report, error) {
	data, err := loadFile(path)
	if err != nil {
		return nil, err
	}
	all := extractStrings(data, minLen, wide)
	var list []foundString
	tags := map[string]int{}
	for _, s := range all {
		if onlyTagged && s.tag == "" {
			continue
		}
		if grep != "" && !strings.Contains(strings.ToLower(s.text), strings.ToLower(grep)) {
			continue
		}
		list = append(list, s)
		if s.tag != "" {
			tags[s.tag]++
		}
	}
	r := newReport("Strings", path)
	r.AddRaw("Strings", groupDigits(int64(len(list))), float64(len(list)), "", true)
	r.Add("Minimum length", strconv.Itoa(minLen))
	if wide {
		r.Add("Encodings", "ASCII + UTF-16LE")
	} else {
		r.Add("Encodings", "ASCII")
	}
	var tagList []string
	for t, n := range tags {
		tagList = append(tagList, fmt.Sprintf("%s×%d", t, n))
	}
	sort.Strings(tagList)
	if len(tagList) > 0 {
		r.AddHL("Indicators", strings.Join(tagList, ", "))
	}
	var rows [][]string
	var body strings.Builder
	for _, s := range list {
		enc := "A"
		if s.wide {
			enc = "W"
		}
		fmt.Fprintf(&body, "0x%08x %s %-8s %s\n", s.off, enc, s.tag, s.text)
		tag := s.tag
		if tag != "" {
			tag = color(tag, cOrange+cBold)
		}
		rows = append(rows, []string{fmt.Sprintf("0x%08x", s.off), enc, tag, s.text})
	}
	if len(rows) > 0 {
		r.SetLong([]string{"Offset", "Enc", "Tag", "String"}, rows, 300)
		var short [][]string // on the screen a long string is shortened
		for _, row := range rows[:min(len(rows), 300)] {
			short = append(short, []string{row[0], row[1], row[2], trunc(row[3], 70)})
		}
		r.colorRows = short
	}
	r.Body = ""
	r.Copy = body.String()
	return r, nil
}

func runEntropy(path string, blocks int) (*Report, error) {
	data, err := loadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, errors.New("file is empty")
	}
	blocks = max(1, min(blocks, len(data)))
	bs := (len(data) + blocks - 1) / blocks
	bs = max(bs, 64)
	r := newReport("Entropy Map", path)
	e := shannonEntropy(data)
	r.AddRaw("Overall", fmt.Sprintf("%.4f bits/byte — %s", e, entropyVerdict(e)), e, "bpb", true)
	r.Add("Block size", humanBytes(float64(bs)))
	var rows [][]string
	var values []float64
	high := 0
	var regions []string
	inHigh := -1
	for off := 0; off < len(data); off += bs {
		end := min(off+bs, len(data))
		be := shannonEntropy(data[off:end])
		values = append(values, be)
		if be >= 7.2 {
			high++
			if inHigh < 0 {
				inHigh = off
			}
		} else if inHigh >= 0 {
			regions = append(regions, fmt.Sprintf("0x%x–0x%x", inHigh, off))
			inHigh = -1
		}
		rows = append(rows, []string{fmt.Sprintf("0x%08x", off), humanBytes(float64(end - off)), entropyBar(be) + fmt.Sprintf(" %.3f", be)})
	}
	if inHigh >= 0 {
		regions = append(regions, fmt.Sprintf("0x%x–0x%x", inHigh, len(data)))
	}
	r.Add("Profile", sparkline(values, 50))
	r.AddRaw("High-entropy blocks", fmt.Sprintf("%d of %d (≥ 7.2)", high, len(values)), float64(high), "", false)
	if len(regions) > 0 {
		r.AddHL("High regions", trunc(strings.Join(regions, ", "), 120))
		r.Note("High-entropy regions usually hold compressed, packed or encrypted data.")
	}
	r.SetTable([]string{"Offset", "Block", "Entropy (0–8)"}, rows)
	return r, nil
}

// lastHeat keeps the byte frequencies of the last runStats for the heatmap.
var lastHeat [256]int

func runStats(path string) (*Report, error) {
	data, err := loadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, errors.New("file is empty")
	}
	var freq [256]int
	sum := 0.0
	for _, c := range data {
		freq[c]++
		sum += float64(c)
	}
	n := float64(len(data))
	unique := 0
	chi := 0.0
	exp := n / 256
	for _, f := range freq {
		if f > 0 {
			unique++
		}
		chi += (float64(f) - exp) * (float64(f) - exp) / exp
	}
	// serial correlation (ent algorithm)
	var t1, t2, t3 float64
	for i := 0; i < len(data); i++ {
		a := float64(data[i])
		b := float64(data[(i+1)%len(data)])
		t1 += a * b
		t2 += a
		t3 += a * a
	}
	scc := 0.0
	if d := n*t3 - t2*t2; d != 0 {
		scc = (n*t1 - t2*t2) / d
	}
	// Monte Carlo π from 6-byte points
	inside, total := 0, 0
	for i := 0; i+6 <= len(data); i += 6 {
		x := float64(int(data[i])<<16|int(data[i+1])<<8|int(data[i+2])) / 16777215
		y := float64(int(data[i+3])<<16|int(data[i+4])<<8|int(data[i+5])) / 16777215
		total++
		if x*x+y*y <= 1 {
			inside++
		}
	}
	r := newReport("Byte Statistics", path)
	e := shannonEntropy(data)
	r.AddRaw("Entropy", fmt.Sprintf("%.4f bits/byte  (random ≈ 8.0)", e), e, "bpb", true)
	r.AddRaw("Chi-square", fmt.Sprintf("%.2f  (random ≈ 255 ± 23)", chi), chi, "", false)
	r.AddRaw("Arithmetic mean", fmt.Sprintf("%.4f  (random ≈ 127.5)", sum/n), sum/n, "", false)
	if total > 0 {
		pi := 4 * float64(inside) / float64(total)
		r.AddRaw("Monte Carlo π", fmt.Sprintf("%.6f  (error %.2f%%)", pi, math.Abs(pi-math.Pi)/math.Pi*100), pi, "", false)
	}
	r.AddRaw("Serial correlation", fmt.Sprintf("%+.6f  (random ≈ 0.0)", scc), scc, "", false)
	r.Add("Unique byte values", fmt.Sprintf("%d / 256", unique))
	looksRandom := e > 7.9 && chi < 400 && math.Abs(scc) < 0.01
	if looksRandom {
		r.AddHL("Assessment", "indistinguishable from random — encrypted or compressed")
	} else {
		r.Add("Assessment", entropyVerdict(e))
	}
	type kvp struct {
		b byte
		c int
	}
	var ks []kvp
	for i, f := range freq {
		if f > 0 {
			ks = append(ks, kvp{byte(i), f})
		}
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i].c > ks[j].c })
	var rows [][]string
	for i := 0; i < len(ks) && i < 16; i++ {
		ch := "."
		if ks[i].b >= 0x20 && ks[i].b < 0x7f {
			ch = string(rune(ks[i].b))
		}
		rows = append(rows, []string{fmt.Sprintf("0x%02X", ks[i].b), ch, groupDigits(int64(ks[i].c)),
			fmt.Sprintf("%.2f%%", float64(ks[i].c)/n*100), hbar(float64(ks[i].c)/float64(ks[0].c), 30, cMagenta)})
	}
	r.SetTable([]string{"Byte", "Char", "Count", "Share", "Distribution"}, rows)
	lastHeat = freq
	return r, nil
}

// heatmap prints a 16×16 byte-frequency grid.
func heatmap(freq [256]int) {
	peak := 0
	for _, f := range freq {
		peak = max(peak, f)
	}
	shades := []string{cDim, cBlue, cCyan, cGreen, cYellow, cOrange, cRed}
	section("Byte heatmap  (row = high nibble, column = low nibble)")
	fmt.Print("       ")
	for c := 0; c < 16; c++ {
		fmt.Print(color(fmt.Sprintf("%X  ", c), cCyan))
	}
	fmt.Println()
	for row := 0; row < 16; row++ {
		fmt.Print(color(fmt.Sprintf("    %X_ ", row), cCyan))
		for col := 0; col < 16; col++ {
			f := freq[row*16+col]
			if f == 0 {
				fmt.Print(color("·  ", cDim))
				continue
			}
			lvl := int(math.Log1p(float64(f)) / math.Log1p(float64(peak)) * float64(len(shades)-1))
			fmt.Print(color("██ ", shades[max(1, lvl)]))
		}
		fmt.Println()
	}
}

type diffRange struct{ off, length int }

func runDiff(pathA, pathB string, maxRanges int) (*Report, []diffRange, []byte, []byte, error) {
	a, err := loadFile(pathA)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	b, err := loadFile(pathB)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	n := min(len(a), len(b))
	var ranges []diffRange
	diffBytes := 0
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			diffBytes++
			if len(ranges) > 0 && ranges[len(ranges)-1].off+ranges[len(ranges)-1].length >= i-3 {
				ranges[len(ranges)-1].length = i - ranges[len(ranges)-1].off + 1
			} else {
				ranges = append(ranges, diffRange{i, 1})
			}
		}
	}
	r := newReport("Binary Diff", pathA+" ↔ "+pathB)
	r.Add("Size A", groupDigits(int64(len(a)))+" bytes")
	r.Add("Size B", groupDigits(int64(len(b)))+" bytes")
	ha, hb := sha256.Sum256(a), sha256.Sum256(b)
	same := diffBytes == 0 && len(a) == len(b)
	if same {
		r.AddHL("Result", "IDENTICAL (byte for byte)")
	} else {
		r.AddHL("Result", "DIFFERENT")
		r.AddRaw("Differing bytes", groupDigits(int64(diffBytes)), float64(diffBytes), "", false)
		r.Add("Diff regions", groupDigits(int64(len(ranges))))
		if n > 0 {
			sim := float64(n-diffBytes) / float64(max(len(a), len(b))) * 100
			text := fmt.Sprintf("%.2f%%", sim)
			if text == "100.00%" {
				text = "over 99.99%" // the files do differ
			}
			r.AddRaw("Similarity", text, sim, "%", true)
		}
		if len(ranges) > 0 {
			r.Add("First difference", fmt.Sprintf("0x%x (%s)", ranges[0].off, groupDigits(int64(ranges[0].off))))
		}
		if len(a) != len(b) {
			r.Add("Size change", fmt.Sprintf("%+d bytes (extra data after 0x%x)", len(b)-len(a), n))
		}
	}
	r.Add("SHA-256 A", hex.EncodeToString(ha[:]))
	r.Add("SHA-256 B", hex.EncodeToString(hb[:]))
	var rows [][]string
	for i, rg := range ranges {
		if i >= maxRanges {
			break
		}
		show := min(rg.length, 12)
		rows = append(rows, []string{strconv.Itoa(i + 1), fmt.Sprintf("0x%08x", rg.off), groupDigits(int64(rg.length)),
			hexStr(a[rg.off : rg.off+show]), hexStr(b[rg.off : rg.off+show])})
	}
	if len(rows) > 0 {
		r.SetTable([]string{"#", "Offset", "Length", "A", "B"}, rows)
	}
	if len(ranges) > maxRanges {
		r.Note(fmt.Sprintf("%d more regions not listed.", len(ranges)-maxRanges))
	}
	return r, ranges, a, b, nil
}

// sideBySide prints both files around a diff range, highlighting changes.
func sideBySide(a, b []byte, rg diffRange) {
	w := 8
	start := max(0, (rg.off/w)*w-w)
	const most = 256 // bytes of one region on the screen
	end := min(max(len(a), len(b)), rg.off+min(rg.length, most)+w*2)
	fmt.Println(color(fmt.Sprintf("  %-10s %-26s   %-26s", "offset", "A", "B"), cCyan+cBold))
	for off := start; off < end; off += w {
		line := color(fmt.Sprintf("  %08x  ", off), cCyan)
		for _, side := range [][]byte{a, b} {
			for j := 0; j < w; j++ {
				i := off + j
				if i >= len(side) {
					line += "   "
					continue
				}
				clr := byteColor(side[i])
				if i >= len(a) || i >= len(b) || a[i] != b[i] {
					clr = cRed + cBold
				}
				line += color(fmt.Sprintf("%02x ", side[i]), clr)
			}
			line += color(" │ ", cDim)
		}
		fmt.Println(line)
	}
	if rg.length > most {
		hintMsg(fmt.Sprintf("… %s more bytes of this region", groupDigits(int64(rg.length-most))))
	}
}

func runPatch(path string, offset int64, newBytes []byte, out string, inPlace bool) (*Report, error) {
	data, err := loadFile(path)
	if err != nil {
		return nil, err
	}
	if offset+int64(len(newBytes)) > int64(len(data)) {
		return nil, fmt.Errorf("patch of %d bytes at 0x%x runs past the end of the file (%s bytes)", len(newBytes), offset, groupDigits(int64(len(data))))
	}
	before := append([]byte(nil), data[offset:offset+int64(len(newBytes))]...)
	copy(data[offset:], newBytes)
	r := newReport("Patch Bytes", path)
	r.Add("Offset", fmt.Sprintf("0x%x (%s)", offset, groupDigits(offset)))
	r.Add("Before", hexStr(before))
	r.AddHL("After", hexStr(newBytes))
	target := out
	if inPlace {
		bak := path + ".bak"
		for i := 1; ; i++ { // an earlier backup holds the file before the earlier patch
			if _, err := os.Lstat(bak); err != nil {
				break
			}
			bak = fmt.Sprintf("%s.bak%d", path, i)
		}
		orig, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(bak, orig, modeOf(path)); err != nil {
			return nil, fmt.Errorf("cannot write backup: %v", err)
		}
		r.Add("Backup", bak)
		target = path
	}
	if target == "" {
		target = path + ".patched"
	}
	if !inPlace {
		if err := notTheSame(path, target); err != nil {
			return nil, fmt.Errorf("%v (use --inplace, it keeps a backup)", err)
		}
	}
	if err := os.WriteFile(target, data, modeOf(path)); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	r.AddHL("Written", target)
	r.Add("New SHA-256", hex.EncodeToString(sum[:]))
	ctxStart := max(0, offset-16) &^ 15
	r.Body = plainDump(data[ctxStart:min(int64(len(data)), offset+int64(len(newBytes))+32)], ctxStart, 16)
	return r, nil
}

type sigHit struct {
	sig signature
	off int
}

// findSignatures scans for known magic numbers at every offset >= from.
func findSignatures(data []byte, from int) []sigHit {
	var hits []sigHit
	for _, s := range signatures {
		if len(s.magic) < 3 || s.ext == "txt" || s.ext == "sh" || s.ext == "pyc" || s.ext == "der" || s.ext == "ico" || s.ext == "riff" {
			continue // too short / too common to be meaningful mid-file
		}
		off := 0
		for {
			i := bytes.Index(data[off:], s.magic)
			if i < 0 {
				break
			}
			start := off + i - s.offset
			if start >= from {
				hits = append(hits, sigHit{s, start})
			}
			off += i + 1
			if len(hits) > 5000 {
				break
			}
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].off < hits[j].off })
	// drop duplicates at the same offset (e.g. Mach-O fat vs Java class)
	var out []sigHit
	for _, h := range hits {
		if len(out) > 0 && out[len(out)-1].off == h.off {
			continue
		}
		out = append(out, h)
	}
	return out
}

func carveEnd(data []byte, h sigHit, next int) int {
	if h.sig.trailer != nil {
		if i := bytes.Index(data[h.off+len(h.sig.magic):next], h.sig.trailer); i >= 0 {
			return min(next, h.off+len(h.sig.magic)+i+len(h.sig.trailer)+h.sig.trailerX)
		}
	}
	return next
}

func runCarve(path string, outDir string) (*Report, error) {
	data, err := loadFile(path)
	if err != nil {
		return nil, err
	}
	hits := carveFiles(data)
	r := newReport("Carve Embedded Files", path)
	r.AddRaw("Files found", groupDigits(int64(len(hits))), float64(len(hits)), "", true)
	var rows [][]string
	written := 0
	for i, h := range hits {
		size := h.end - h.off
		dest := ""
		if outDir != "" && size > 0 {
			name := fmt.Sprintf("carved_%03d_0x%x.%s", i+1, h.off, h.sig.ext)
			dest = filepath.Join(outDir, name)
			if err := os.MkdirAll(outDir, 0o755); err != nil {
				return nil, err
			}
			if err := os.WriteFile(dest, data[h.off:h.end], 0o644); err != nil {
				return nil, err
			}
			written++
		}
		saved := ""
		if dest != "" {
			saved = filepath.Base(dest)
		}
		rows = append(rows, []string{strconv.Itoa(i + 1), fmt.Sprintf("0x%08x", h.off), h.sig.name, humanBytes(float64(size)), h.state, saved})
	}
	if len(rows) > 0 {
		r.SetLong([]string{"#", "Offset", "Type", "Size", "End", "Saved as"}, rows, 300)
	}
	if outDir != "" {
		r.Add("Carved", fmt.Sprintf("%d file(s) → %s", written, outDir))
	}
	if len(hits) > 0 {
		r.Note("complete: the structure of the file was followed to its end · cut off: the data ends or breaks first · estimated: up to the next signature.")
	}
	return r, nil
}

func xorBytes(data, key []byte) []byte {
	out := make([]byte, len(data))
	for i := range data {
		out[i] = data[i] ^ key[i%len(key)]
	}
	return out
}

func englishScore(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	score := 0.0
	for _, c := range b {
		switch {
		case c == ' ':
			score += 3
		case c >= 'a' && c <= 'z':
			score += 2
			if strings.IndexByte("etaoinshr", c) >= 0 {
				score++
			}
		case c >= 'A' && c <= 'Z':
			score += 1.5
		case c >= '0' && c <= '9' || c == '.' || c == ',' || c == '\n':
			score += 1
		case c >= 0x20 && c < 0x7f:
			score += 0.5
		default:
			score -= 3
		}
	}
	return score / float64(len(b))
}

func runXorBrute(path string) (*Report, error) {
	data, err := loadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, errors.New("file is empty")
	}
	sample := data[:min(len(data), 65536)]
	type cand struct {
		key   byte
		score float64
		out   []byte
	}
	var cands []cand
	for k := 0; k < 256; k++ {
		out := xorBytes(sample, []byte{byte(k)})
		cands = append(cands, cand{byte(k), englishScore(out), out})
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].score > cands[j].score })
	r := newReport("XOR Brute Force", path)
	r.AddHL("Best key", fmt.Sprintf("0x%02x  ('%s')", cands[0].key, printableChar(cands[0].key)))
	r.AddRaw("Best score", fmt.Sprintf("%.2f", cands[0].score), cands[0].score, "", false)
	var rows [][]string
	for i := 0; i < 8; i++ {
		c := cands[i]
		prev := strings.Map(func(r rune) rune {
			if r >= 0x20 && r < 0x7f {
				return r
			}
			return '.'
		}, latin(c.out[:min(len(c.out), 48)]))
		rows = append(rows, []string{strconv.Itoa(i + 1), fmt.Sprintf("0x%02x", c.key), fmt.Sprintf("%.2f", c.score), prev})
	}
	r.SetTable([]string{"Rank", "Key", "Score", "Preview"}, rows)
	if cands[0].score < 1.2 {
		r.Note("No key produced readable text — the data may use a multi-byte key, or not be XOR-encoded.")
	}
	if len(data) > len(sample) {
		r.Note("Scored on the first 64 KiB.")
	}
	return r, nil
}

func printableChar(b byte) string {
	if b >= 0x20 && b < 0x7f {
		return string(rune(b))
	}
	return "."
}

func parseKey(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty key")
	}
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "0x") || strings.HasPrefix(low, "hex:") {
		k, err := decodeHexLoose(low[map[bool]int{true: 2, false: 4}[low[1] == 'x']:])
		if err == nil && len(k) == 0 {
			err = errors.New("empty key")
		}
		return k, err
	}
	return []byte(s), nil
}

func secEntropy(r io.ReaderAt, off, size int64) float64 {
	if size <= 0 || size > 256<<20 {
		return 0
	}
	buf := make([]byte, size)
	n, _ := r.ReadAt(buf, off)
	return shannonEntropy(buf[:n])
}

func yesNo(ok bool, good string, bad string) string {
	if ok {
		return color("✔ "+good, cGreen)
	}
	return color("✘ "+bad, cRed)
}

func runBinaryInfo(path string) (*Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if ef, err := elf.NewFile(f); err == nil {
		defer ef.Close()
		return elfReport(path, f, ef), nil
	}
	if pf, err := pe.NewFile(f); err == nil {
		defer pf.Close()
		return peReport(path, f, pf), nil
	}
	if mf, err := macho.NewFile(f); err == nil {
		defer mf.Close()
		return machoReport(path, f, mf), nil
	}
	if ff, err := macho.NewFatFile(f); err == nil {
		defer ff.Close()
		r := newReport("Binary Analysis", path)
		r.AddHL("Format", "Mach-O universal binary")
		for _, a := range ff.Arches {
			r.Add("Architecture", a.Cpu.String())
		}
		return r, nil
	}
	return nil, errors.New("not an ELF, PE or Mach-O executable")
}

func elfReport(path string, f *os.File, ef *elf.File) *Report {
	r := newReport("Binary Analysis", path)
	r.AddHL("Format", fmt.Sprintf("ELF %s %s", strings.TrimPrefix(ef.Class.String(), "ELFCLASS"), strings.TrimPrefix(ef.Type.String(), "ET_")))
	r.Add("Architecture", strings.TrimPrefix(ef.Machine.String(), "EM_")+"  ("+strings.TrimPrefix(ef.Data.String(), "ELFDATA")+")")
	r.Add("OS / ABI", strings.TrimPrefix(ef.OSABI.String(), "ELFOSABI_"))
	r.Add("Entry point", fmt.Sprintf("0x%x", ef.Entry))
	var interp string
	nx, relro, stackSaid := true, false, false
	for _, p := range ef.Progs {
		switch p.Type {
		case elf.PT_INTERP:
			b := make([]byte, p.Filesz)
			p.ReadAt(b, 0)
			interp = strings.TrimRight(string(b), "\x00")
		case elf.PT_GNU_STACK:
			nx, stackSaid = p.Flags&elf.PF_X == 0, true
		case elf.PT_GNU_RELRO:
			relro = true
		}
	}
	if interp != "" {
		r.Add("Interpreter", interp)
	} else {
		r.Add("Linking", "static")
	}
	bindNow := false
	if v, err := ef.DynValue(elf.DT_FLAGS); err == nil && len(v) > 0 && v[0]&uint64(elf.DF_BIND_NOW) != 0 {
		bindNow = true
	}
	if v, err := ef.DynValue(elf.DT_FLAGS_1); err == nil && len(v) > 0 && v[0]&uint64(elf.DF_1_NOW) != 0 {
		bindNow = true
	}
	symNames := map[string]bool{}
	syms, symErr := ef.Symbols()
	for _, s := range syms {
		symNames[s.Name] = true
	}
	dsyms, _ := ef.DynamicSymbols()
	for _, s := range dsyms {
		symNames[s.Name] = true
	}
	pie := ef.Type == elf.ET_DYN
	relroTxt := "✘ none"
	if relro && bindNow {
		relroTxt = "✔ full"
	} else if relro {
		relroTxt = "~ partial"
	}
	relroClr := map[bool]string{true: cGreen, false: cOrange}[relro && bindNow]
	if !relro {
		relroClr = cRed
	}
	r.Add("PIE", yesNo(pie, "enabled (ASLR-friendly)", "disabled — fixed load address"))
	if stackSaid {
		r.Add("NX stack", yesNo(nx, "enabled", "executable stack"))
	} else {
		r.Add("NX stack", color("not stated in the file (no GNU_STACK header)", cOrange))
	}
	r.Add("RELRO", color(relroTxt, relroClr))
	r.Add("Stack canary", yesNo(symNames["__stack_chk_fail"] || symNames["__stack_chk_guard"], "present", "not found"))
	r.Add("FORTIFY", yesNo(func() bool {
		for n := range symNames {
			if strings.HasSuffix(n, "_chk") && !strings.HasPrefix(n, "__stack_chk") {
				return true
			}
		}
		return false
	}(), "fortified functions used", "none found"))
	r.Add("Symbols", yesNo(symErr == nil, fmt.Sprintf("%d symbols", len(syms)), "stripped"))
	if libs, err := ef.ImportedLibraries(); err == nil && len(libs) > 0 {
		r.Add("Libraries", strings.Join(libs, ", "))
	}
	var rows [][]string
	for _, s := range ef.Sections {
		if s.Name == "" {
			continue
		}
		e := 0.0
		if s.Type != elf.SHT_NOBITS {
			e = secEntropy(f, int64(s.Offset), int64(s.Size))
		}
		flags := ""
		if s.Flags&elf.SHF_ALLOC != 0 {
			flags += "A"
		}
		if s.Flags&elf.SHF_WRITE != 0 {
			flags += "W"
		}
		if s.Flags&elf.SHF_EXECINSTR != 0 {
			flags += "X"
		}
		rows = append(rows, []string{s.Name, strings.TrimPrefix(s.Type.String(), "SHT_"), fmt.Sprintf("0x%x", s.Addr), humanBytes(float64(s.Size)), flags, entropyBar(e) + fmt.Sprintf(" %.2f", e)})
	}
	r.SetTable([]string{"Section", "Type", "Address", "Size", "Flags", "Entropy"}, rows)
	return r
}

func peReport(path string, f *os.File, pf *pe.File) *Report {
	r := newReport("Binary Analysis", path)
	var dllChars uint16
	var entry, imageBase uint64
	var subsystem uint16
	bits := "32-bit"
	switch oh := pf.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		dllChars, entry, imageBase, subsystem = oh.DllCharacteristics, uint64(oh.AddressOfEntryPoint), uint64(oh.ImageBase), oh.Subsystem
	case *pe.OptionalHeader64:
		dllChars, entry, imageBase, subsystem, bits = oh.DllCharacteristics, uint64(oh.AddressOfEntryPoint), oh.ImageBase, oh.Subsystem, "64-bit"
	}
	kind := "EXE"
	if pf.Characteristics&pe.IMAGE_FILE_DLL != 0 {
		kind = "DLL"
	}
	r.AddHL("Format", fmt.Sprintf("PE %s %s", bits, kind))
	machine := map[uint16]string{pe.IMAGE_FILE_MACHINE_I386: "x86", pe.IMAGE_FILE_MACHINE_AMD64: "x86-64",
		pe.IMAGE_FILE_MACHINE_ARM64: "ARM64", pe.IMAGE_FILE_MACHINE_ARMNT: "ARM"}[pf.Machine]
	if machine == "" {
		machine = fmt.Sprintf("0x%x", pf.Machine)
	}
	r.Add("Architecture", machine)
	r.Add("Subsystem", map[uint16]string{2: "Windows GUI", 3: "Windows console", 1: "native", 10: "EFI application"}[subsystem])
	r.Add("Compiled", time.Unix(int64(pf.TimeDateStamp), 0).UTC().Format("2006-01-02 15:04:05 UTC")+"  (header timestamp)")
	r.Add("Entry point", fmt.Sprintf("0x%x  (image base 0x%x)", entry, imageBase))
	r.Add("ASLR", yesNo(dllChars&pe.IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE != 0, "dynamic base", "fixed base"))
	r.Add("High-entropy VA", yesNo(dllChars&pe.IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA != 0, "enabled", "disabled"))
	r.Add("DEP / NX", yesNo(dllChars&pe.IMAGE_DLLCHARACTERISTICS_NX_COMPAT != 0, "enabled", "disabled"))
	r.Add("Control Flow Guard", yesNo(dllChars&pe.IMAGE_DLLCHARACTERISTICS_GUARD_CF != 0, "enabled", "disabled"))
	r.Add("SEH", yesNo(dllChars&pe.IMAGE_DLLCHARACTERISTICS_NO_SEH == 0, "used", "NO_SEH"))
	if libs, err := pf.ImportedLibraries(); err == nil && len(libs) > 0 {
		r.Add("DLLs", trunc(strings.Join(libs, ", "), 200))
	}
	if syms, err := pf.ImportedSymbols(); err == nil {
		r.Add("Imported APIs", strconv.Itoa(len(syms)))
		var risky []string
		seen := map[string]bool{}
		for _, s := range syms {
			name := strings.SplitN(s, ":", 2)[0]
			for _, api := range []string{"VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread", "LoadLibrary", "GetProcAddress", "InternetOpen", "URLDownloadToFile", "WinExec", "ShellExecute", "CryptEncrypt", "IsDebuggerPresent", "SetWindowsHookEx"} {
				if strings.HasPrefix(name, api) && !seen[name] {
					seen[name] = true
					risky = append(risky, name)
				}
			}
		}
		if len(risky) > 0 {
			sort.Strings(risky)
			r.Add("Notable APIs", color(trunc(strings.Join(risky, ", "), 200), cOrange))
		}
	}
	var rows [][]string
	for _, s := range pf.Sections {
		e := secEntropy(f, int64(s.Offset), int64(s.Size))
		flags := ""
		if s.Characteristics&pe.IMAGE_SCN_MEM_READ != 0 {
			flags += "R"
		}
		if s.Characteristics&pe.IMAGE_SCN_MEM_WRITE != 0 {
			flags += "W"
		}
		if s.Characteristics&pe.IMAGE_SCN_MEM_EXECUTE != 0 {
			flags += "X"
		}
		rows = append(rows, []string{s.Name, fmt.Sprintf("0x%x", s.VirtualAddress), humanBytes(float64(s.VirtualSize)), humanBytes(float64(s.Size)), flags, entropyBar(e) + fmt.Sprintf(" %.2f", e)})
		if e > 7.2 {
			r.Note(fmt.Sprintf("Section %s has entropy %.2f — possibly packed or encrypted.", s.Name, e))
		}
		if strings.Contains(flags, "W") && strings.Contains(flags, "X") {
			r.Note(fmt.Sprintf("Section %s is writable and executable (common in packers).", s.Name))
		}
	}
	r.SetTable([]string{"Section", "Virtual addr", "Virtual size", "Raw size", "Flags", "Entropy"}, rows)
	return r
}

func machoReport(path string, f *os.File, mf *macho.File) *Report {
	r := newReport("Binary Analysis", path)
	r.AddHL("Format", "Mach-O "+strings.TrimPrefix(mf.Type.String(), "Type"))
	r.Add("Architecture", mf.Cpu.String())
	r.Add("PIE", yesNo(mf.Flags&macho.FlagPIE != 0, "enabled", "disabled"))
	r.Add("NX heap", yesNo(mf.Flags&macho.FlagNoHeapExecution != 0, "enabled", "not set"))
	if libs, err := mf.ImportedLibraries(); err == nil && len(libs) > 0 {
		r.Add("Libraries", trunc(strings.Join(libs, ", "), 200))
	}
	var rows [][]string
	for _, s := range mf.Sections {
		e := secEntropy(f, int64(s.Offset), int64(s.Size))
		rows = append(rows, []string{s.Seg + "," + s.Name, fmt.Sprintf("0x%x", s.Addr), humanBytes(float64(s.Size)), entropyBar(e) + fmt.Sprintf(" %.2f", e)})
	}
	r.SetTable([]string{"Section", "Address", "Size", "Entropy"}, rows)
	return r
}

var convertFormats = []string{"carray", "python", "go", "rust", "base64", "hex", "hexdump"}

func convertBytes(data []byte, format, name string) (string, error) {
	var b strings.Builder
	list := func(prefix, sep string, perLine int) string {
		var s strings.Builder
		for i, c := range data {
			if i%perLine == 0 {
				s.WriteString("\n    ")
			}
			fmt.Fprintf(&s, "%s%02x%s", prefix, c, sep)
		}
		return strings.TrimSuffix(s.String(), " ")
	}
	switch format {
	case "carray":
		fmt.Fprintf(&b, "unsigned char %s[%d] = {%s\n};\n", name, len(data), strings.TrimSuffix(list("0x", ", ", 12), ","))
	case "python":
		fmt.Fprintf(&b, "%s = bytes([%s\n])\n", name, strings.TrimSuffix(list("0x", ", ", 12), ","))
	case "go":
		fmt.Fprintf(&b, "var %s = []byte{%s\n}\n", name, list("0x", ", ", 12))
	case "rust":
		fmt.Fprintf(&b, "const %s: [u8; %d] = [%s\n];\n", strings.ToUpper(name), len(data), strings.TrimSuffix(list("0x", ", ", 12), ","))
	case "base64":
		enc := base64.StdEncoding.EncodeToString(data)
		for i := 0; i < len(enc); i += 76 {
			b.WriteString(enc[i:min(i+76, len(enc))] + "\n")
		}
	case "hex":
		b.WriteString(hex.EncodeToString(data) + "\n")
	case "hexdump":
		b.WriteString(plainDump(data, 0, 16) + "\n")
	default:
		return "", fmt.Errorf("unknown format %q (use %s)", format, strings.Join(convertFormats, ", "))
	}
	return b.String(), nil
}

func varName(path string) string {
	n := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	n = regexp.MustCompile(`[^A-Za-z0-9_]`).ReplaceAllString(n, "_")
	if n == "" || (n[0] >= '0' && n[0] <= '9') {
		n = "data_" + n
	}
	return n
}
