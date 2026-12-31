package main

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"debug/elf"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"strconv"
	"strings"
)

// How a carved file ends: found by reading its structure, cut off by the end
// of the data, or only guessed (the format has no length we can follow).
const (
	endExact = "complete"
	endCut   = "cut off"
	endGuess = "estimated"
)

type carved struct {
	sigHit
	end   int
	state string
}

// carveFiles finds the files inside data. Signatures that only look like a
// file, and parts of a file that was already found, are left out.
func carveFiles(data []byte) []carved {
	hits := findSignatures(data, 0)
	var out []carved
	until := map[string]int{} // end of the last complete file per type
	for i, h := range hits {
		if h.off < until[h.sig.ext] {
			continue
		}
		next := len(data)
		if i+1 < len(hits) {
			next = hits[i+1].off
		}
		end, state := fileEnd(data, h)
		switch state {
		case "":
			continue
		case endGuess:
			end = carveEnd(data, h, next)
		case endCut:
			end = min(max(end, h.off+len(h.sig.magic)), len(data))
		}
		if end > h.off {
			until[h.sig.ext] = end
			out = append(out, carved{h, end, state})
		}
	}
	return out
}

// fileEnd reads the structure of the file at h.off. An empty state means that
// the bytes are no file of this type.
func fileEnd(data []byte, h sigHit) (int, string) {
	d := data[h.off:]
	n := len(d)
	at := func(rel int, exact bool) (int, string) { // rel = length of the file
		if rel <= 0 {
			return 0, ""
		}
		if rel > n || !exact {
			return h.off + min(rel, n), endCut
		}
		return h.off + rel, endExact
	}
	le32 := func(p int) int { return int(binary.LittleEndian.Uint32(d[p:])) }
	be32 := func(p int) int { return int(binary.BigEndian.Uint32(d[p:])) }
	switch h.sig.ext {
	case "png":
		for p := 8; ; {
			if p+12 > n {
				return at(n, false)
			}
			size := be32(p)
			for _, c := range d[p+4 : p+8] {
				if c|0x20 < 'a' || c|0x20 > 'z' {
					if p == 8 {
						return 0, ""
					}
					return at(p, false)
				}
			}
			end := string(d[p+4:p+8]) == "IEND"
			p += 12 + size
			if end {
				return at(p, true)
			}
		}
	case "jpg":
		for p := 2; ; {
			if p+4 > n {
				return at(n, false)
			}
			if d[p] != 0xff {
				if p < 20 {
					return 0, ""
				}
				return at(p, false)
			}
			m := d[p+1]
			if m == 0xff {
				p++
				continue
			}
			if m == 0xd9 {
				return at(p+2, true)
			}
			if m < 0xc0 && m != 0x01 {
				if p < 20 {
					return 0, ""
				}
				return at(p, false)
			}
			if m == 0x01 || m >= 0xd0 && m <= 0xd7 {
				p += 2
				continue
			}
			p += 2 + int(d[p+2])<<8 + int(d[p+3])
			if m != 0xda {
				continue
			}
			for p+1 < n && !(d[p] == 0xff && d[p+1] != 0 && (d[p+1] < 0xd0 || d[p+1] > 0xd7)) {
				p++
			}
		}
	case "gif":
		if n < 13 || d[5] != 'a' {
			return 0, ""
		}
		p := 13
		if d[10]&0x80 != 0 {
			p += 3 << (d[10]&7 + 1)
		}
		for p < n {
			switch d[p] {
			case 0x3b:
				return at(p+1, true)
			case 0x21:
				p += 2
			case 0x2c:
				if p+10 >= n {
					return at(n, false)
				}
				if f := d[p+9]; f&0x80 != 0 {
					p += 3 << (f&7 + 1)
				}
				p += 11
			default:
				return at(p, false)
			}
			for p < n && d[p] != 0 {
				p += int(d[p]) + 1
			}
			p++
		}
		return at(n, false)
	case "webp":
		if n < 12 || string(d[:4]) != "RIFF" {
			return 0, ""
		}
		return at(8+le32(4), true)
	case "zip":
		for from := 0; ; {
			i := bytes.Index(d[from:], []byte("PK\x05\x06"))
			if i < 0 || from+i+22 > n {
				return at(n, false)
			}
			e := from + i
			if e-le32(e+12) == le32(e+16) {
				return at(e+22+int(d[e+20])+int(d[e+21])<<8, true)
			}
			from = e + 4
		}
	case "pdf":
		stop := n
		if i := bytes.Index(d[5:], []byte("%PDF-")); i >= 0 {
			stop = i + 5
		}
		i := bytes.LastIndex(d[:stop], []byte("%%EOF"))
		if i < 0 {
			return at(stop, false)
		}
		i += 5
		if i < n && d[i] == '\r' {
			i++
		}
		if i < n && d[i] == '\n' {
			i++
		}
		return at(i, true)
	case "elf":
		f, err := elf.NewFile(bytes.NewReader(d))
		if err != nil {
			return 0, ""
		}
		end := 0
		if f.Class == elf.ELFCLASS64 && n >= 64 {
			end = int(f.ByteOrder.Uint64(d[40:])) + int(f.ByteOrder.Uint16(d[58:]))*int(f.ByteOrder.Uint16(d[60:]))
		} else if n >= 52 {
			end = int(f.ByteOrder.Uint32(d[32:])) + int(f.ByteOrder.Uint16(d[46:]))*int(f.ByteOrder.Uint16(d[48:]))
		}
		for _, p := range f.Progs {
			end = max(end, int(p.Off+p.Filesz))
		}
		for _, s := range f.Sections {
			if s.Type != elf.SHT_NOBITS {
				end = max(end, int(s.Offset+s.FileSize))
			}
		}
		return at(end, true)
	case "sqlite":
		if n < 100 {
			return 0, ""
		}
		page := int(d[16])<<8 | int(d[17])
		if page == 1 {
			page = 65536
		}
		if page < 512 || page&(page-1) != 0 {
			return 0, ""
		}
		if be32(28) == 0 || be32(24) != be32(92) {
			return 0, endGuess // written by an old version: no page count
		}
		return at(page*be32(28), true)
	case "7z":
		if n < 32 {
			return 0, ""
		}
		a, b := binary.LittleEndian.Uint64(d[12:]), binary.LittleEndian.Uint64(d[20:])
		if crc32.ChecksumIEEE(d[12:32]) != uint32(le32(8)) || a > 1<<40 || b > 1<<40 {
			return 0, ""
		}
		return at(32+int(a+b), true)
	case "cab":
		if n < 36 || le32(4) != 0 || d[25] != 1 {
			return 0, ""
		}
		return at(le32(8), true)
	case "gz":
		if n < 18 || d[3]&0xe0 != 0 {
			return 0, ""
		}
		end := 0
		for end < n && bytes.HasPrefix(d[end:], h.sig.magic) {
			rd := bytes.NewReader(d[end:])
			z, err := gzip.NewReader(rd)
			if err != nil {
				break
			}
			z.Multistream(false)
			if _, err = io.Copy(io.Discard, z); err != nil {
				if end == 0 && errors.Is(err, io.ErrUnexpectedEOF) {
					return at(n, false)
				}
				break
			}
			end = n - rd.Len()
		}
		return at(end, true)
	case "bz2":
		if n < 14 || d[3] < '1' || d[3] > '9' || string(d[4:10]) != "1AY&SY" && string(d[4:10]) != "\x17rE8P\x90" {
			return 0, ""
		}
		rd := bytes.NewReader(d)
		_, err := io.Copy(io.Discard, bzip2.NewReader(rd))
		if err == nil {
			return at(n, true)
		}
		if strings.Contains(err.Error(), "continuation") { // two bytes of what follows were read
			return at(n-rd.Len()-2, true)
		}
		return at(n-rd.Len(), false)
	case "xz":
		for from := 12; ; {
			i := bytes.Index(d[min(from, n):], []byte("YZ"))
			if i < 0 {
				return at(n, false)
			}
			e := from + i + 2
			if e%4 == 0 && e >= 24 && bytes.Equal(d[e-4:e-2], d[6:8]) && crc32.ChecksumIEEE(d[e-8:e-2]) == uint32(le32(e-12)) {
				if idx := e - 12 - (le32(e-8)+1)*4; idx >= 12 && d[idx] == 0 {
					return at(e, true)
				}
			}
			from = e
		}
	case "mp4":
		p := 0
		for p+8 <= n && mp4Boxes[string(d[p+4:p+8])] {
			size := be32(p)
			if size == 1 && p+16 <= n {
				size = int(binary.BigEndian.Uint64(d[p+8:]))
			}
			if size == 0 {
				return at(n, true)
			}
			if size < 8 || size > 1<<40 {
				break
			}
			p += size
		}
		return at(p, true)
	case "ogg":
		p := 0
		for p+27 <= n && string(d[p:p+4]) == "OggS" && d[p+4] == 0 {
			segs := int(d[p+26])
			if p+27+segs > n {
				return at(n, false)
			}
			size := 27 + segs
			for _, s := range d[p+27 : p+27+segs] {
				size += int(s)
			}
			p += size
		}
		return at(p, true)
	case "tar":
		p := 0
		for p+512 <= n && string(d[p+257:p+262]) == "ustar" {
			size, err := strconv.ParseInt(strings.Trim(string(d[p+124:p+136]), " \x00"), 8, 64)
			if err != nil {
				break
			}
			p += 512 + int((size+511)&^511)
		}
		if p == 0 {
			return 0, ""
		}
		zeros := 0
		for p+512 <= n && (zeros < 2 || p%10240 != 0) && len(bytes.Trim(d[p:p+512], "\x00")) == 0 {
			p += 512
			zeros++
		}
		return at(p, zeros >= 2)
	case "evtx":
		if n < 4096 || d[42]|d[43] == 0 {
			return 0, ""
		}
		return at(4096+(int(d[42])|int(d[43])<<8)*65536, true)
	case "reg":
		if n < 4096 || n > 4100 && string(d[4096:4100]) != "hbin" {
			return 0, ""
		}
		return at(4096+le32(40), true)
	case "dex":
		if n < 112 || d[7] != 0 {
			return 0, ""
		}
		return at(le32(32), true)
	case "iso":
		if n < 32768+88 {
			return 0, ""
		}
		return at(le32(32768+80)*2048, true)
	case "pcap":
		p := 24
		for p+16 <= n {
			a, b := le32(p+8), le32(p+12)
			if a > b || a > 1<<18 || le32(p+4) >= 1e9 {
				break
			}
			p += 16 + a
		}
		return at(p, true)
	case "pcapng":
		p, le32 := 0, le32
		if n > 12 && d[8] == 0x1a { // written on a big-endian machine
			le32 = be32
		}
		for p+12 <= n {
			t, size := le32(p), le32(p+4)
			if p > 0 && t > 0x20 && t != 0x0a0d0d0a && t != 0x40000bad && t != 0xbad && t != 0x80000001 {
				break
			}
			if size < 12 || size%4 != 0 || p+size <= n && le32(p+size-4) != size {
				break
			}
			p += size
		}
		return at(p, true)
	case "pem", "key":
		i := bytes.Index(d, []byte("\n-----END "))
		if i < 0 {
			return 0, ""
		}
		i += 10
		j := bytes.Index(d[i:], []byte("-----"))
		if j < 0 || j > 80 {
			return 0, ""
		}
		i += j + 5
		if i < n && d[i] == '\r' {
			i++
		}
		if i < n && d[i] == '\n' {
			i++
		}
		return at(i, true)
	case "swf":
		if n < 9 || d[3] > 60 {
			return 0, ""
		}
		return at(le32(4), true)
	}
	return 0, endGuess
}

var mp4Boxes = map[string]bool{"ftyp": true, "moov": true, "mdat": true, "free": true, "skip": true, "wide": true, "uuid": true,
	"moof": true, "mfra": true, "sidx": true, "styp": true, "meta": true, "udta": true, "emsg": true, "ssix": true, "prft": true}
