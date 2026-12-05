package main

import (
	"path/filepath"
	"strconv"
)

const (
	appName    = "OByteForge"
	appVersion = "1.0.1"
	appAuthor  = "khaled.s.haddad"
	appWebsite = "owlsec.org"
	appTagline = "Hex Inspector · Editor · Binary Workbench"
	appModules = "Inspect │ Hex │ Search │ Strings │ Entropy │ Diff │ Patch │ ELF/PE"
	bannerWord = "OBYTEFORGE"
)

type Config struct {
	Width      int    `json:"hex_width"`
	PageRows   int    `json:"page_rows"`
	MinString  int    `json:"min_string_len"`
	MaxLoadMiB int    `json:"max_load_mib"`
	SaveDir    string `json:"save_dir"`
	Clipboard  bool   `json:"clipboard"`
	MaxHistory int    `json:"max_history"`
	UTC        bool   `json:"utc_timestamps"`
}

func defaultConfig() Config {
	return Config{Width: 16, PageRows: 20, MinString: 5, MaxLoadMiB: 1024,
		SaveDir: filepath.Join(homeDir, "Documents"), Clipboard: true, MaxHistory: 500}
}

func (c *Config) sanitize() {
	if c.Width != 8 && c.Width != 16 && c.Width != 32 {
		c.Width = 16
	}
	c.PageRows = max(4, min(c.PageRows, 200))
	c.MinString = max(3, min(c.MinString, 64))
	c.MaxLoadMiB = max(16, min(c.MaxLoadMiB, 16384))
}

func toolSettings() []setting {
	return []setting{
		{"Bytes per row", func() string { return strconv.Itoa(CFG.Width) }, func() {
			CFG.Width = map[int]int{8: 16, 16: 32, 32: 8}[CFG.Width]
		}},
		{"Rows per page", func() string { return strconv.Itoa(CFG.PageRows) }, func() {
			CFG.PageRows = askInt("Rows per page", CFG.PageRows, 4, 200)
		}},
		{"Minimum string length", func() string { return strconv.Itoa(CFG.MinString) }, func() {
			CFG.MinString = askInt("Minimum string length", CFG.MinString, 3, 64)
		}},
		{"Max file size to load (MiB)", func() string { return strconv.Itoa(CFG.MaxLoadMiB) }, func() {
			CFG.MaxLoadMiB = askInt("Max file size to load (MiB)", CFG.MaxLoadMiB, 16, 16384)
		}},
	}
}
