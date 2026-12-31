package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

func modeOf(path string) os.FileMode {
	if st, err := os.Stat(path); err == nil {
		return st.Mode().Perm()
	}
	return 0o644
}

// notTheSame refuses to write a result over the file it was made from.
func notTheSame(in, out string) error {
	a, err := os.Stat(in)
	if err != nil {
		return nil
	}
	if b, err := os.Stat(out); err == nil && os.SameFile(a, b) {
		return fmt.Errorf("%s is the input file itself", out)
	}
	return nil
}

func loadFile(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, fmt.Errorf("%s is a directory", path)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if st.Size() > int64(CFG.MaxLoadMiB)<<20 {
		return nil, fmt.Errorf("file is %s — larger than the %d MiB load limit (Settings)", humanBytes(float64(st.Size())), CFG.MaxLoadMiB)
	}
	return os.ReadFile(path)
}

// parseOffset accepts 1234, 0x4D2, 4D2h, 1k/1m and negative values from the end.
func parseOffset(s string, size int64) (int64, error) {
	t := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "_", ""))
	if t == "" {
		return 0, errors.New("empty offset")
	}
	neg := strings.HasPrefix(t, "-")
	t = strings.TrimPrefix(t, "-")
	mul := int64(1)
	switch {
	case strings.HasSuffix(t, "k"):
		mul, t = 1<<10, t[:len(t)-1]
	case strings.HasSuffix(t, "m") && !strings.HasPrefix(t, "0x"):
		mul, t = 1<<20, t[:len(t)-1]
	}
	var v int64
	var err error
	switch {
	case strings.HasPrefix(t, "0x"):
		v, err = strconv.ParseInt(t[2:], 16, 64)
	case strings.HasSuffix(t, "h"):
		v, err = strconv.ParseInt(t[:len(t)-1], 16, 64)
	default:
		v, err = strconv.ParseInt(t, 10, 64)
	}
	if err != nil {
		return 0, fmt.Errorf("invalid offset %q (use 1234, 0x4D2 or -16 from the end)", s)
	}
	v *= mul
	if neg {
		v = size - v
	}
	if v < 0 || v > size {
		return 0, fmt.Errorf("offset %s is outside the file (size %s)", s, groupDigits(size))
	}
	return v, nil
}

func decodeHexLoose(s string) ([]byte, error) {
	t := strings.NewReplacer("0x", "", "0X", "", `\x`, "", ":", "", ",", "", "-", "", " ", "", "\t", "", "\n", "", "\r", "").Replace(s)
	if len(t)%2 == 1 {
		return nil, errors.New("hex input has an odd number of digits")
	}
	b, err := hex.DecodeString(t)
	if err != nil {
		return nil, fmt.Errorf("invalid hex: %v", err)
	}
	return b, nil
}

func hexStr(b []byte) string {
	parts := make([]string, len(b))
	for i, c := range b {
		parts[i] = fmt.Sprintf("%02x", c)
	}
	return strings.Join(parts, " ")
}

// byteColor gives each byte class its own colour in the hex views.
func byteColor(c byte) string {
	switch {
	case c == 0x00:
		return cDim
	case c == 0x09 || c == 0x0a || c == 0x0d || c == 0x20:
		return cGreen
	case c > 0x20 && c < 0x7f:
		return cWhite
	case c == 0xff:
		return cOrange
	default:
		return cMagenta
	}
}

// hexLines renders a coloured hex dump. hl marks offsets (relative to data) to highlight.
func hexLines(data []byte, base int64, width int, hl func(int) bool) []string {
	var out []string
	for i := 0; i < len(data); i += width {
		end := min(i+width, len(data))
		var hx, as strings.Builder
		for j := 0; j < width; j++ {
			if i+j < end {
				c := data[i+j]
				clr := byteColor(c)
				if hl != nil && hl(i+j) {
					clr = cRed + cBold + "\033[7m"
				}
				hx.WriteString(color(fmt.Sprintf("%02x", c), clr) + " ")
				ch := "."
				if c >= 0x20 && c < 0x7f {
					ch = string(rune(c))
				}
				as.WriteString(color(ch, clr))
			} else {
				hx.WriteString("   ")
				as.WriteString(" ")
			}
			if j%8 == 7 && j != width-1 {
				hx.WriteString(" ")
			}
		}
		out = append(out, fmt.Sprintf("  %s  %s %s%s%s", color(fmt.Sprintf("%08x", base+int64(i)), cCyan), hx.String(),
			color("│", cDim), as.String(), color("│", cDim)))
	}
	return out
}

func plainDump(data []byte, base int64, width int) string {
	return stripANSI(strings.Join(hexLines(data, base, width, nil), "\n"))
}
