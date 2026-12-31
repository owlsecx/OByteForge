package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"
	"unsafe"
)

func cliUsage() {
	u := cliUsageWriter{}
	u.Title()
	u.P("Usage: OByteForge [ACTION] FILE [OPTIONS]      (no arguments = interactive menu)")
	u.H("Actions")
	u.F("--info FILE", "Type, size, hashes, entropy, embedded files")
	u.F("--dump FILE", "Hex dump (with --offset / --length)")
	u.F("--search FILE", "Search with --hex, --text, --utf16 or --regex")
	u.F("--strings FILE", "Extract strings (-n LEN, --ascii-only, --ioc, --grep)")
	u.F("--entropy FILE", "Entropy per block (--blocks N)")
	u.F("--stats FILE", "Chi-square, mean, π, serial correlation")
	u.F("--diff A B", "Binary diff of two files")
	u.F("--patch FILE", "Write --bytes HEX at --offset (to --out or --inplace)")
	u.F("--extract FILE", "Save --offset/--length to --out")
	u.F("--carve FILE", "Find embedded files (--out DIR to carve them)")
	u.F("--xor FILE --key KEY", "XOR a file (--out OUT)")
	u.F("--xor-brute FILE", "Try every single-byte key")
	u.F("--binary FILE", "ELF / PE / Mach-O headers and hardening")
	u.F("--convert FILE --to FMT", "carray, python, go, rust, base64, hex, hexdump")
	u.H("Output")
	u.F("--json", "Print the report as JSON")
	u.F("--save FILE", "Also save the report (.txt .json .html)")
	u.F("--no-color", "Disable ANSI colours")
	u.F("--version", "Show version")
	u.H("Examples")
	for _, e := range []string{
		"OByteForge --info malware.bin --json",
		"OByteForge --strings malware.bin --ioc",
		"OByteForge --search firmware.img --hex 'ff d8 ff'",
		"OByteForge --diff v1.bin v2.bin",
		"OByteForge --binary /usr/bin/ssh",
	} {
		u.E(e)
	}
}

func cliMain(args []string) int {
	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		info, dump, search, strs, entropy, stats, diff, patch, extract, carve string
		xorF, xorBrute, binary, convert, offS, lenS, hexP, textP, utf16P, reP string
		bytesS, out, key, to, grep, saveFile                                  string
		asciiOnly, ioc, inPlace, jsonOut, noCol, version, help                bool
		minLen, blocks                                                        int
	)
	for _, f := range []struct {
		p    *string
		name string
	}{{&info, "info"}, {&dump, "dump"}, {&search, "search"}, {&strs, "strings"}, {&entropy, "entropy"},
		{&stats, "stats"}, {&diff, "diff"}, {&patch, "patch"}, {&extract, "extract"}, {&carve, "carve"},
		{&xorF, "xor"}, {&xorBrute, "xor-brute"}, {&binary, "binary"}, {&convert, "convert"},
		{&offS, "offset"}, {&lenS, "length"}, {&hexP, "hex"}, {&textP, "text"}, {&utf16P, "utf16"},
		{&reP, "regex"}, {&bytesS, "bytes"}, {&out, "out"}, {&key, "key"}, {&to, "to"}, {&grep, "grep"}, {&saveFile, "save"}} {
		fs.StringVar(f.p, f.name, "", "")
	}
	fs.BoolVar(&asciiOnly, "ascii-only", false, "")
	fs.BoolVar(&ioc, "ioc", false, "")
	fs.BoolVar(&inPlace, "inplace", false, "")
	fs.IntVar(&minLen, "n", 0, "")
	fs.IntVar(&blocks, "blocks", 32, "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.BoolVar(&noCol, "no-color", false, "")
	fs.BoolVar(&version, "version", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			cliUsage()
			return 0
		}
		return cliFail(err.Error())
	}
	if noCol || jsonOut {
		noColor = true
	}
	if help {
		cliUsage()
		return 0
	}
	if version {
		fmt.Println(appName, appVersion)
		return 0
	}
	if minLen <= 0 {
		minLen = CFG.MinString
	}
	fileSize := func(p string) int64 {
		st, err := os.Stat(cleanPath(p))
		if err != nil {
			return 0
		}
		return st.Size()
	}
	var r *Report
	switch {
	case info != "":
		r, err = runInspect(cleanPath(info))
	case dump != "":
		p := cleanPath(dump)
		var data []byte
		data, err = loadFile(p)
		if err != nil {
			break
		}
		off, length := int64(0), int64(min(len(data), 512))
		if offS != "" {
			if off, err = parseOffset(offS, int64(len(data))); err != nil {
				break
			}
		}
		if lenS != "" {
			if length, err = parseOffset(lenS, int64(len(data))); err != nil {
				break
			}
		}
		end := min(int64(len(data)), off+length)
		if jsonOut || saveFile != "" {
			r = newReport("Hex Dump", p)
			r.Add("Range", fmt.Sprintf("0x%x–0x%x", off, end))
			r.Body = plainDump(data[off:end], off, CFG.Width)
		} else {
			for _, l := range hexLines(data[off:end], off, CFG.Width, nil) {
				fmt.Println(l)
			}
			return 0
		}
	case search != "":
		var p pattern
		switch {
		case hexP != "":
			p, err = parseHexPattern(hexP)
		case textP != "":
			p = textPattern(textP, false)
		case utf16P != "":
			p = textPattern(utf16P, true)
		case reP == "":
			return cliFail("--search needs --hex, --text, --utf16 or --regex")
		}
		if err == nil {
			r, err = runSearch(cleanPath(search), p, reP)
		}
	case strs != "":
		r, err = runStrings(cleanPath(strs), minLen, !asciiOnly, ioc, grep)
		if err == nil && !jsonOut && saveFile == "" && len(r.Rows) > 0 && !stdoutTTY {
			fmt.Print(r.Copy) // piped: plain list, like strings(1)
			return 0
		}
	case entropy != "":
		r, err = runEntropy(cleanPath(entropy), blocks)
	case stats != "":
		r, err = runStats(cleanPath(stats))
	case diff != "":
		b := ""
		if len(pos) > 0 {
			b = pos[0]
		}
		if b == "" {
			return cliFail("--diff needs two files: --diff A B")
		}
		r, _, _, _, err = runDiff(cleanPath(diff), cleanPath(b), 50)
		if err == nil && strings.HasPrefix(r.Metrics[2].Value, "DIFFERENT") {
			r.exitCode = 1
		}
	case patch != "":
		p := cleanPath(patch)
		if offS == "" || bytesS == "" {
			return cliFail("--patch needs --offset and --bytes")
		}
		var off int64
		if off, err = parseOffset(offS, fileSize(p)); err == nil {
			var nb []byte
			if nb, err = decodeHexLoose(bytesS); err == nil {
				if out != "" {
					out = cleanPath(out)
				}
				r, err = runPatch(p, off, nb, out, inPlace)
			}
		}
	case extract != "":
		p := cleanPath(extract)
		if out == "" || offS == "" {
			return cliFail("--extract needs --offset, --out (and optional --length)")
		}
		var data []byte
		if data, err = loadFile(p); err == nil {
			var off, length int64
			if off, err = parseOffset(offS, int64(len(data))); err == nil {
				length = int64(len(data)) - off
				if lenS != "" {
					length, err = parseOffset(lenS, int64(len(data)))
				}
				if err == nil && off+length > int64(len(data)) {
					err = errors.New("range runs past the end of the file")
				}
				if err == nil {
					err = notTheSame(p, cleanPath(out))
				}
				if err == nil {
					err = os.WriteFile(cleanPath(out), data[off:off+length], 0o644)
				}
				if err == nil {
					r = newReport("Extract Range", p)
					r.AddHL("Written", fmt.Sprintf("%s bytes → %s", groupDigits(length), out))
					r.Add("Type", identify(data[off:off+length]))
				}
			}
		}
	case carve != "":
		dir := ""
		if out != "" {
			dir = cleanPath(out)
		}
		r, err = runCarve(cleanPath(carve), dir)
	case xorF != "":
		if key == "" {
			return cliFail("--xor needs --key")
		}
		var k, data []byte
		if k, err = parseKey(key); err == nil {
			if data, err = loadFile(cleanPath(xorF)); err == nil {
				res := xorBytes(data, k)
				if out == "" && (jsonOut || saveFile != "") {
					return cliFail("--xor writes the result itself: give --out for it")
				}
				if out == "" {
					os.Stdout.Write(res)
					return 0
				}
				if err = notTheSame(cleanPath(xorF), cleanPath(out)); err != nil {
					break
				}
				if err = os.WriteFile(cleanPath(out), res, 0o644); err == nil {
					r = newReport("XOR Apply", xorF)
					r.AddHL("Written", out)
					r.Add("Result type", identify(res))
				}
			}
		}
	case xorBrute != "":
		r, err = runXorBrute(cleanPath(xorBrute))
	case binary != "":
		r, err = runBinaryInfo(cleanPath(binary))
	case convert != "":
		if to == "" {
			return cliFail("--convert needs --to " + strings.Join(convertFormats, "|"))
		}
		var data []byte
		if data, err = loadFile(cleanPath(convert)); err == nil {
			var s string
			if s, err = convertBytes(data, to, varName(convert)); err == nil {
				if jsonOut || saveFile != "" {
					r = newReport("Convert → "+to, convert)
					r.Add("Input", groupDigits(int64(len(data)))+" bytes")
					r.Body = s
					if out != "" {
						err = os.WriteFile(cleanPath(out), []byte(s), 0o644)
					}
					break
				}
				if out != "" {
					err = os.WriteFile(cleanPath(out), []byte(s), 0o644)
					if err == nil && !jsonOut {
						okMsg("Written → " + out)
					}
					return cliFinish(nil, err, jsonOut, "")
				}
				fmt.Print(s)
				return 0
			}
		}
	default:
		if len(pos) > 0 {
			r, err = runInspect(cleanPath(pos[0]))
		} else {
			return cliFail("no action selected")
		}
	}
	return cliFinish(r, err, jsonOut, saveFile)
}

const (
	cRed     = "\033[91m"
	cGreen   = "\033[92m"
	cYellow  = "\033[93m"
	cCyan    = "\033[96m"
	cWhite   = "\033[97m"
	cBold    = "\033[1m"
	cReset   = "\033[0m"
	cMagenta = "\033[95m"
	cBlue    = "\033[94m"
	cDim     = "\033[2m"
	cOrange  = "\033[38;5;214m"

	cursorHide = "\033[?25l"
	cursorShow = "\033[?25h"
	eraseLine  = "\033[2K"
)

var (
	stdoutTTY = isTTY(os.Stdout)
	noColor   = os.Getenv("NO_COLOR") != "" || !stdoutTTY
	ansiRe    = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
)

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func color(text string, clrs ...string) string {
	if noColor || len(clrs) == 0 {
		return text
	}
	return strings.Join(clrs, "") + text + cReset
}

// stripANSI removes escape codes so widths can be measured.
func stripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

func visLen(s string) int { return utf8.RuneCountInString(stripANSI(s)) }

func padRight(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

func padLeft(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return strings.Repeat(" ", d) + s
	}
	return s
}

func trunc(s string, n int) string {
	r := []rune(s)
	if n < 2 || len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func clearScreen() {
	if stdoutTTY {
		fmt.Print("\033[H\033[2J\033[3J")
	}
}

type winsize struct{ Row, Col, Xpixel, Ypixel uint16 }

func terminalWidth() int {
	ws := &winsize{}
	for _, fd := range []uintptr{os.Stdout.Fd(), os.Stdin.Fd(), os.Stderr.Fd()} {
		r, _, _ := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(ws)))
		if r == 0 && ws.Col > 0 {
			return int(ws.Col)
		}
	}
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 0 {
		return c
	}
	return 80
}

func lineWidth() int { return min(terminalWidth(), 70) }
