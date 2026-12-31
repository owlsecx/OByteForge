package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func moduleInspect(ctx context.Context) {
	printHeader("Inspect File — type, hashes, entropy")
	section("Input")
	r, err := runInspect(askFile("File path"))
	if handleErr(err) {
		finishReport(r)
	}
}

// moduleHexView is an interactive pager: n/p/g/s/w/q.
func moduleHexView(ctx context.Context) {
	printHeader("Hex Viewer")
	section("Input")
	path := askFile("File path")
	data, err := loadFile(path)
	if !handleErr(err) {
		return
	}
	if len(data) == 0 {
		warnMsg("File is empty.")
		return
	}
	width := CFG.Width
	page := int64(width * CFG.PageRows)
	var off int64
	var hlStart, hlLen int64 = -1, 0
	var lastPat pattern
	for {
		clearScreen()
		printHeader(fmt.Sprintf("Hex Viewer — %s  (%s bytes)", filepath.Base(path), groupDigits(int64(len(data)))))
		end := min(off+page, int64(len(data)))
		hl := func(i int) bool {
			abs := off + int64(i)
			return hlStart >= 0 && abs >= hlStart && abs < hlStart+hlLen
		}
		fmt.Println()
		for _, l := range hexLines(data[off:end], off, width, hl) {
			fmt.Println(l)
		}
		fmt.Println()
		frac := float64(end) / float64(len(data))
		fmt.Printf("  %s %s  %s\n", progressBar(frac, 30), color(fmt.Sprintf("0x%x–0x%x", off, end), cWhite),
			color(fmt.Sprintf("%.1f%%", frac*100), cDim))
		fmt.Println(color("  [Enter/n] next  [p] prev  [g OFF] goto  [s PATTERN] search  [w] width  [i] inspect byte  [q] quit", cDim))
		fmt.Println(color("  PATTERN: text, or hex prefixed with x: (e.g. s x:4d 5a ?? 00)", cDim))
		cmd := strings.TrimSpace(askRaw("Command"))
		verb, arg, _ := strings.Cut(cmd, " ")
		switch strings.ToLower(verb) {
		case "", "n":
			if end < int64(len(data)) {
				off = end
			}
		case "p":
			off = max(0, off-page)
		case "g":
			v, err := parseOffset(arg, int64(len(data)))
			if err != nil {
				errMsg(err.Error())
				time.Sleep(1200 * time.Millisecond)
				continue
			}
			off = (v / int64(width)) * int64(width)
			hlStart, hlLen = v, 1
		case "w":
			width = map[int]int{8: 16, 16: 32, 32: 8}[width]
			page = int64(width * CFG.PageRows)
			off = (off / int64(width)) * int64(width)
		case "s":
			if arg != "" {
				var p pattern
				var err error
				if strings.HasPrefix(arg, "x:") {
					p, err = parseHexPattern(arg[2:])
				} else {
					p = textPattern(arg, false)
				}
				if err != nil {
					errMsg(err.Error())
					time.Sleep(1200 * time.Millisecond)
					continue
				}
				lastPat = p
			}
			if lastPat.bytes == nil {
				errMsg("Give a pattern: s TEXT or s x:HEX")
				time.Sleep(1200 * time.Millisecond)
				continue
			}
			from := int64(0)
			if hlStart >= 0 {
				from = hlStart + 1
			}
			hits := findAll(data[from:], lastPat, 1)
			if len(hits) == 0 && from > 0 {
				hits = findAll(data, lastPat, 1) // wrap around
				from = 0
			}
			if len(hits) == 0 {
				errMsg("Not found.")
				time.Sleep(1200 * time.Millisecond)
				continue
			}
			hlStart, hlLen = from+int64(hits[0]), int64(len(lastPat.bytes))
			off = max(0, (hlStart/int64(width))*int64(width)-int64(width)*2)
		case "i":
			v, err := parseOffset(arg, int64(len(data))-1)
			if err != nil {
				errMsg("Usage: i OFFSET")
				time.Sleep(1200 * time.Millisecond)
				continue
			}
			b := data[v:min(int64(len(data)), v+8)]
			infoMsg(fmt.Sprintf("0x%x: u8=%d i8=%d bin=%08b char=%q", v, b[0], int8(b[0]), b[0], printableChar(b[0])))
			if len(b) >= 4 {
				infoMsg(fmt.Sprintf("u32 LE=%d BE=%d", uint32(b[0])|uint32(b[1])<<8|uint32(b[2])<<16|uint32(b[3])<<24,
					uint32(b[3])|uint32(b[2])<<8|uint32(b[1])<<16|uint32(b[0])<<24))
			}
			askRaw("Enter to continue")
		case "q", "x":
			logResult("Hex Viewer", path, fmt.Sprintf("viewed to 0x%x", end))
			return
		default:
			errMsg("Unknown command.")
			time.Sleep(900 * time.Millisecond)
		}
	}
}

func moduleSearch(ctx context.Context) {
	printHeader("Search Bytes")
	section("Input")
	path := askFile("File path")
	section("Pattern type")
	ch := menuChoice([][2]string{
		{"1", "Hex bytes   (4d 5a ?? 00 — ?? = any byte)"},
		{"2", "ASCII text"},
		{"3", "UTF-16LE text (Windows wide strings)"},
		{"4", "Regular expression (on raw bytes)"},
	}, "Choose")
	var p pattern
	regex := ""
	for {
		var err error
		switch ch {
		case "1":
			p, err = parseHexPattern(askRequired("Hex pattern"))
		case "2":
			p = textPattern(askRequired("Text"), false)
		case "3":
			p = textPattern(askRequired("Text"), true)
		default:
			regex = askRequired("Regex")
			_, err = regexp.Compile(regex)
		}
		if err == nil {
			break
		}
		errMsg(err.Error())
	}
	r, err := runSearch(path, p, regex)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleStrings(ctx context.Context) {
	printHeader("Strings — with IOC tagging")
	section("Input")
	path := askFile("File path")
	minLen := askInt("Minimum length", CFG.MinString, 3, 64)
	wide := askYN("Include UTF-16LE (wide) strings?", true)
	only := askYN("Only show tagged indicators (URL, IP, path…)?", false)
	grep := ask("Filter text (Enter = all)")
	r, err := runStrings(path, minLen, wide, only, grep)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleEntropy(ctx context.Context) {
	printHeader("Entropy Map")
	section("Input")
	path := askFile("File path")
	blocks := askInt("Number of blocks", 32, 4, 512)
	r, err := runEntropy(path, blocks)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleStats(ctx context.Context) {
	printHeader("Byte Statistics — randomness tests")
	section("Input")
	r, err := runStats(askFile("File path"))
	if !handleErr(err) {
		return
	}
	r.Print()
	heatmap(lastHeat)
	r.SkipPrint = true
	finishReport(r)
}

func moduleDiff(ctx context.Context) {
	printHeader("Binary Diff")
	section("Input")
	a := askFile("File A")
	b := askFile("File B")
	r, ranges, da, db, err := runDiff(a, b, 50)
	if !handleErr(err) {
		return
	}
	r.Print()
	if len(ranges) > 0 && askYN("Show side-by-side hex of the first regions?", true) {
		for i, rg := range ranges {
			if i >= 5 {
				break
			}
			section(fmt.Sprintf("Region %d — 0x%x (%s bytes)", i+1, rg.off, groupDigits(int64(rg.length))))
			sideBySide(da, db, rg)
		}
	}
	r.SkipPrint = true
	finishReport(r)
}

func modulePatch(ctx context.Context) {
	printHeader("Patch Bytes")
	section("Input")
	path := askFile("File path")
	st, _ := os.Stat(path)
	var off int64
	for {
		v, err := parseOffset(askRequired("Offset (1234, 0x4D2, -16 from end)"), st.Size())
		if err == nil {
			off = v
			break
		}
		errMsg(err.Error())
	}
	var nb []byte
	for {
		s := askRequired("New bytes (hex, or t:TEXT for text)")
		if strings.HasPrefix(s, "t:") {
			nb = []byte(s[2:])
			break
		}
		b, err := decodeHexLoose(s)
		if err == nil && len(b) > 0 {
			nb = b
			break
		}
		errMsg("Enter hex bytes like 90 90 or t:hello")
	}
	section("Write to")
	ch := menuChoice([][2]string{{"1", "A copy  (" + filepath.Base(path) + ".patched)"}, {"2", "Another path"}, {"3", "The file itself (a .bak backup is made)"}}, "Choose")
	out, inPlace := "", false
	switch ch {
	case "2":
		out = cleanPath(askRequired("Output path"))
		if !confirmOverwrite(out) {
			return
		}
	case "3":
		if !askYN("Overwrite "+filepath.Base(path)+" in place?", false) {
			infoMsg("Cancelled.")
			return
		}
		inPlace = true
	}
	r, err := runPatch(path, off, nb, out, inPlace)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleCarve(ctx context.Context) {
	printHeader("Extract & Carve")
	section("Mode")
	ch := menuChoice([][2]string{{"1", "Scan for embedded files (and carve them)"}, {"2", "Extract a byte range to a file"}}, "Choose")
	section("Input")
	path := askFile("File path")
	if ch == "2" {
		data, err := loadFile(path)
		if !handleErr(err) {
			return
		}
		var off, length int64
		for {
			v, err := parseOffset(askRequired("Start offset"), int64(len(data)))
			if err == nil {
				off = v
				break
			}
			errMsg(err.Error())
		}
		for {
			s := askDefault("Length (bytes, 0x…, or 'end')", "end")
			if s == "end" {
				length = int64(len(data)) - off
				break
			}
			v, err := parseOffset(s, int64(len(data)))
			if err == nil && v > 0 && off+v <= int64(len(data)) {
				length = v
				break
			}
			errMsg("Length must fit inside the file.")
		}
		chunk := data[off : off+length]
		infoMsg(fmt.Sprintf("Extracting %s bytes (%s)", groupDigits(length), identify(chunk)))
		dest := saveToLocation(chunk, fmt.Sprintf("%s_0x%x_%d.bin", filepath.Base(path), off, length))
		if dest != "" {
			logResult("Extract Range", path, fmt.Sprintf("0x%x+%d → %s", off, length, dest))
		}
		return
	}
	r, err := runCarve(path, "")
	if !handleErr(err) {
		return
	}
	r.Print()
	r.SkipPrint = true
	if len(r.Rows) > 0 && askYN("Carve every hit into files?", false) {
		dir := cleanPath(askDefault("Output directory", filepath.Join(CFG.SaveDir, "carved_"+filepath.Base(path))))
		r2, err := runCarve(path, dir)
		if handleErr(err) {
			for _, m := range r2.Metrics {
				if m.Name == "Carved" {
					okMsg(m.Value)
				}
			}
			r = r2
			r.SkipPrint = true
		}
	}
	finishReport(r)
}

func moduleXor(ctx context.Context) {
	printHeader("XOR Tools")
	section("Mode")
	ch := menuChoice([][2]string{{"1", "Brute-force single-byte key (find hidden text)"}, {"2", "Apply a key to a file"}}, "Choose")
	section("Input")
	path := askFile("File path")
	if ch == "1" {
		r, err := runXorBrute(path)
		if handleErr(err) {
			finishReport(r)
			best := strings.Fields(r.Metrics[0].Value)[0]
			if askYN("Decode the whole file with key "+best+" and save it?", false) {
				data, _ := loadFile(path)
				k, _ := decodeHexLoose(best)
				saveToLocation(xorBytes(data, k), filepath.Base(path)+".xor")
			}
		}
		return
	}
	var key []byte
	for {
		k, err := parseKey(askRequired("Key (text, or 0x41 / hex:4142 for bytes)"))
		if err == nil {
			key = k
			break
		}
		errMsg(err.Error())
	}
	data, err := loadFile(path)
	if !handleErr(err) {
		return
	}
	out := xorBytes(data, key)
	r := newReport("XOR Apply", path)
	r.Add("Key", hexStr(key)+fmt.Sprintf("  (%d bytes)", len(key)))
	r.Add("Result type", identify(out))
	r.Body = plainDump(out[:min(len(out), 128)], 0, 16)
	r.Print()
	r.SkipPrint = true
	saveToLocation(out, filepath.Base(path)+".xor")
	finishReport(r)
}

func moduleBinary(ctx context.Context) {
	printHeader("ELF / PE / Mach-O Analysis")
	section("Input")
	r, err := runBinaryInfo(askFile("Executable path"))
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleConvert(ctx context.Context) {
	printHeader("Convert")
	section("Mode")
	ch := menuChoice([][2]string{{"1", "Binary file → source code / text"}, {"2", "Hex text → binary file"}}, "Choose")
	section("Input")
	if ch == "2" {
		src := askMultiline("Paste hex (spaces, 0x, commas are fine)")
		b, err := decodeHexLoose(src)
		if !handleErr(err) {
			return
		}
		okMsg(fmt.Sprintf("%s bytes · %s", groupDigits(int64(len(b))), identify(b)))
		if p := saveToLocation(b, "from_hex.bin"); p != "" {
			logResult("Hex → Binary", p, fmt.Sprintf("%d bytes", len(b)))
		}
		return
	}
	path := askFile("File path")
	data, err := loadFile(path)
	if !handleErr(err) {
		return
	}
	if len(data) > 4<<20 {
		warnMsg("Large file — source output will be big.")
	}
	section("Output format")
	opts := [][2]string{}
	for i, f := range convertFormats {
		opts = append(opts, [2]string{strconv.Itoa(i + 1), f})
	}
	i, _ := strconv.Atoi(menuChoice(opts, "Choose"))
	format := convertFormats[i-1]
	out, err := convertBytes(data, format, varName(path))
	if !handleErr(err) {
		return
	}
	r := newReport("Convert → "+format, path)
	r.Add("Input", groupDigits(int64(len(data)))+" bytes")
	r.AddHL("Output", groupDigits(int64(len(out)))+" chars")
	r.Body = trunc(out, 3000)
	r.Copy = out
	r.Print()
	r.SkipPrint = true
	ext := map[string]string{"carray": ".h", "python": ".py", "go": ".go", "rust": ".rs", "base64": ".b64", "hex": ".hex", "hexdump": ".txt"}[format]
	saveToLocation([]byte(out), varName(path)+ext)
	finishReport(r)
}

var menuItems []menuItem

func init() {
	menuItems = []menuItem{
		{"1", cGreen, "Inspect File", "Type, hashes, entropy, embedded files", moduleInspect},
		{"2", cGreen, "Hex Viewer", "Page, goto, search — coloured bytes", moduleHexView},
		{"3", cGreen, "Search Bytes", "Hex with ?? wildcards, text, UTF-16, regex", moduleSearch},
		{"4", cGreen, "Strings", "ASCII + UTF-16 with IOC tagging", moduleStrings},
		{"5", cCyan, "Entropy Map", "Find packed / encrypted regions", moduleEntropy},
		{"6", cCyan, "Byte Statistics", "Chi-square, π, correlation, heatmap", moduleStats},
		{"7", cCyan, "Binary Diff", "Diff regions + side-by-side hex", moduleDiff},
		{"8", cMagenta, "Patch Bytes", "Write bytes to a copy or in place", modulePatch},
		{"9", cMagenta, "Extract & Carve", "Byte ranges, embedded file carving", moduleCarve},
		{"A", cMagenta, "XOR Tools", "Brute-force or apply XOR keys", moduleXor},
		{"B", cOrange, "ELF / PE Analysis", "Headers, sections, hardening flags", moduleBinary},
		{"C", cOrange, "Convert", "C / Python / Go / Rust arrays, base64", moduleConvert},
		{"S", cYellow, "Settings", "Configure OByteForge", moduleSettings},
		{"H", cYellow, "History", "View & search past operations", showHistory},
		{"?", cBlue, "Help", "Usage guide", showHelp},
		{"X", cRed, "Exit", "", nil},
	}
}

func toolHelp(h helpBox) {
	h.Hdr("INPUT FORMATS")
	h.Rows("Offsets : 1234 · 0x4D2 · 4D2h · 4k · -16 (16 bytes before the end)",
		"Hex     : 4d 5a 90 00 · 4d5a9000 · 0x4d,0x5a · ?? = any byte",
		"Keys    : text, or 0x41 / hex:4142 for raw bytes",
		"Colours : 00 dim · text white · whitespace green · FF orange · other magenta")
	h.End()
	h.Hdr("HEX VIEWER KEYS")
	h.Rows("Enter / n next page · p previous · g OFFSET goto · w width",
		"s TEXT or s x:HEX search (repeat 's' for next) · i OFFSET inspect · q quit")
	h.End()
	h.Hdr("CLI USAGE  (scripting)")
	h.Rows("OByteForge --help",
		"OByteForge --info file.bin           OByteForge --binary /bin/ls",
		"OByteForge --dump file --offset 0x100 --length 256",
		"OByteForge --search file --hex '4d 5a ?? 00'   (or --text / --utf16 / --regex)",
		"OByteForge --strings file -n 6 --ioc          OByteForge --entropy file",
		"OByteForge --diff a.bin b.bin        OByteForge --carve img.dd --out ./carved",
		"OByteForge --patch f --offset 0x10 --bytes '90 90' [--inplace]",
		"OByteForge --xor f --key 0x5a --out f.dec     OByteForge --xor-brute f",
		"OByteForge --convert f --to carray   OByteForge --stats f --json")
	h.End()
}
