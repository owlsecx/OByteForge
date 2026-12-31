package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode/utf8"
)

type signature struct {
	name, ext string
	offset    int
	magic     []byte
	trailer   []byte // end marker used when carving (nil = until next signature)
	trailerX  int    // extra bytes after the trailer
}

var signatures = []signature{
	{"ELF executable", "elf", 0, []byte("\x7fELF"), nil, 0},
	{"Windows PE (MZ)", "exe", 0, []byte("MZ"), nil, 0},
	{"Mach-O 64-bit", "macho", 0, []byte{0xcf, 0xfa, 0xed, 0xfe}, nil, 0},
	{"Mach-O 32-bit", "macho", 0, []byte{0xce, 0xfa, 0xed, 0xfe}, nil, 0},
	{"Mach-O universal", "macho", 0, []byte{0xca, 0xfe, 0xba, 0xbe}, nil, 0},
	{"Java class / Mach-O fat", "class", 0, []byte{0xca, 0xfe, 0xba, 0xbe}, nil, 0},
	{"Android DEX", "dex", 0, []byte("dex\n"), nil, 0},
	{"WebAssembly", "wasm", 0, []byte("\x00asm"), nil, 0},
	{"PNG image", "png", 0, []byte("\x89PNG\r\n\x1a\n"), []byte("IEND\xaeB`\x82"), 0},
	{"JPEG image", "jpg", 0, []byte{0xff, 0xd8, 0xff}, []byte{0xff, 0xd9}, 0},
	{"GIF image", "gif", 0, []byte("GIF8"), []byte{0x00, 0x3b}, 0},
	{"BMP image", "bmp", 0, []byte("BM"), nil, 0},
	{"TIFF image (LE)", "tif", 0, []byte("II*\x00"), nil, 0},
	{"TIFF image (BE)", "tif", 0, []byte("MM\x00*"), nil, 0},
	{"WebP image", "webp", 8, []byte("WEBP"), nil, 0},
	{"ICO icon", "ico", 0, []byte{0, 0, 1, 0}, nil, 0},
	{"PDF document", "pdf", 0, []byte("%PDF-"), []byte("%%EOF"), 0},
	{"ZIP / DOCX / JAR / APK", "zip", 0, []byte("PK\x03\x04"), []byte("PK\x05\x06"), 18},
	{"gzip", "gz", 0, []byte{0x1f, 0x8b, 0x08}, nil, 0},
	{"bzip2", "bz2", 0, []byte("BZh"), nil, 0},
	{"xz", "xz", 0, []byte{0xfd, '7', 'z', 'X', 'Z', 0}, nil, 0},
	{"zstd", "zst", 0, []byte{0x28, 0xb5, 0x2f, 0xfd}, nil, 0},
	{"7-Zip", "7z", 0, []byte("7z\xbc\xaf\x27\x1c"), nil, 0},
	{"RAR archive", "rar", 0, []byte("Rar!\x1a\x07"), nil, 0},
	{"tar archive", "tar", 257, []byte("ustar"), nil, 0},
	{"CAB archive", "cab", 0, []byte("MSCF"), nil, 0},
	{"ISO-9660 image", "iso", 32769, []byte("CD001"), nil, 0},
	{"SQLite database", "sqlite", 0, []byte("SQLite format 3\x00"), nil, 0},
	{"MS Office (OLE2)", "doc", 0, []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}, nil, 0},
	{"RTF document", "rtf", 0, []byte(`{\rtf`), nil, 0},
	{"MP3 (ID3)", "mp3", 0, []byte("ID3"), nil, 0},
	{"Ogg", "ogg", 0, []byte("OggS"), nil, 0},
	{"FLAC audio", "flac", 0, []byte("fLaC"), nil, 0},
	{"WAV / AVI (RIFF)", "riff", 0, []byte("RIFF"), nil, 0},
	{"MP4 / MOV", "mp4", 4, []byte("ftyp"), nil, 0},
	{"Matroska / WebM", "mkv", 0, []byte{0x1a, 0x45, 0xdf, 0xa3}, nil, 0},
	{"PCAP capture", "pcap", 0, []byte{0xd4, 0xc3, 0xb2, 0xa1}, nil, 0},
	{"PCAPNG capture", "pcapng", 0, []byte{0x0a, 0x0d, 0x0d, 0x0a}, nil, 0},
	{"Windows shortcut (LNK)", "lnk", 0, []byte{0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0}, nil, 0},
	{"Windows registry hive", "reg", 0, []byte("regf"), nil, 0},
	{"Windows event log", "evtx", 0, []byte("ElfFile\x00"), nil, 0},
	{"PEM block", "pem", 0, []byte("-----BEGIN "), []byte("-----END "), 0},
	{"OpenSSH private key", "key", 0, []byte("-----BEGIN OPENSSH PRIVATE KEY"), nil, 0},
	{"DER / ASN.1", "der", 0, []byte{0x30, 0x82}, nil, 0},
	{"Python bytecode", "pyc", 2, []byte("\r\n"), nil, 0},
	{"Shell script", "sh", 0, []byte("#!"), nil, 0},
	{"XML document", "xml", 0, []byte("<?xml"), nil, 0},
	{"HTML document", "html", 0, []byte("<!DOCTYPE html"), nil, 0},
	{"UTF-8 BOM text", "txt", 0, []byte{0xef, 0xbb, 0xbf}, nil, 0},
	{"UTF-16LE BOM text", "txt", 0, []byte{0xff, 0xfe}, nil, 0},
	{"LUKS encrypted volume", "luks", 0, []byte("LUKS\xba\xbe"), nil, 0},
	{"KeePass database", "kdbx", 0, []byte{0x03, 0xd9, 0xa2, 0x9a}, nil, 0},
	{"Torrent file", "torrent", 0, []byte("d8:announce"), nil, 0},
	{"Windows minidump", "dmp", 0, []byte("MDMP"), nil, 0},
	{"Core/LZ4 frame", "lz4", 0, []byte{0x04, 0x22, 0x4d, 0x18}, nil, 0},
	{"Debian package", "deb", 0, []byte("!<arch>\ndebian"), nil, 0},
	{"Unix ar archive", "a", 0, []byte("!<arch>\n"), nil, 0},
	{"RPM package", "rpm", 0, []byte{0xed, 0xab, 0xee, 0xdb}, nil, 0},
	{"Flash SWF", "swf", 0, []byte("FWS"), nil, 0},
}

func identify(data []byte) string {
	for _, s := range signatures {
		if s.offset == 2 && s.ext == "pyc" {
			continue // too weak at offset 0 checks
		}
		if len(data) >= s.offset+len(s.magic) && bytes.Equal(data[s.offset:s.offset+len(s.magic)], s.magic) {
			return s.name
		}
	}
	if len(data) == 0 {
		return "empty file"
	}
	sample := data[:min(len(data), 8192)]
	if utf8.Valid(sample) && printableRatio(sample) > 0.95 {
		t := strings.TrimSpace(string(sample))
		switch {
		case (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) && json.Valid(data):
			return "JSON text"
		case strings.Contains(t, "\x00"):
			return "text with NULs"
		}
		return "text (UTF-8 / ASCII)"
	}
	return "unknown binary data"
}

func entropyVerdict(e float64) string {
	switch {
	case e < 1:
		return "very low — repetitive / mostly zeros"
	case e < 4.5:
		return "low — text or structured data"
	case e < 6.5:
		return "medium — code or mixed content"
	case e < 7.5:
		return "high — compressed or packed"
	default:
		return "very high — encrypted, compressed or random"
	}
}
