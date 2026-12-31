package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	homeDir     = userHome()
	configFile  = filepath.Join(homeDir, "."+strings.ToLower(appName)+".json")
	historyFile = filepath.Join(homeDir, "."+strings.ToLower(appName)+"_history.json")
	CFG         = defaultConfig()
)

func userHome() string {
	if h, err := os.UserHomeDir(); err == nil {
		return h
	}
	return "."
}

func loadConfig() {
	CFG = defaultConfig()
	if data, err := os.ReadFile(configFile); err == nil {
		_ = json.Unmarshal(data, &CFG)
	}
	CFG.sanitize()
	if CFG.MaxHistory < 10 {
		CFG.MaxHistory = 500
	}
	if strings.TrimSpace(CFG.SaveDir) == "" {
		CFG.SaveDir = filepath.Join(homeDir, "Documents")
	}
}

func saveConfig() error {
	data, _ := json.MarshalIndent(CFG, "", "  ")
	return os.WriteFile(configFile, data, 0o600)
}

type HistoryEntry struct {
	Timestamp string `json:"timestamp"`
	Operation string `json:"operation"`
	Target    string `json:"target"`
	Result    string `json:"result"`
}

func readHistory() []HistoryEntry {
	var h []HistoryEntry
	if data, err := os.ReadFile(historyFile); err == nil {
		_ = json.Unmarshal(data, &h)
	}
	return h
}

func logResult(op, target, result string) {
	h := append(readHistory(), HistoryEntry{Timestamp: stamp(), Operation: op,
		Target: trunc(stripANSI(target), 200), Result: trunc(stripANSI(result), 200)})
	if len(h) > CFG.MaxHistory {
		h = h[len(h)-CFG.MaxHistory:]
	}
	if data, err := json.MarshalIndent(h, "", "  "); err == nil {
		_ = os.WriteFile(historyFile, data, 0o600)
	}
}

func showHistory(ctx context.Context) {
	printHeader("Operation History")
	h := readHistory()
	if len(h) == 0 {
		infoMsg("History is empty.")
		return
	}
	fmt.Println()
	f := strings.ToLower(ask("Filter by keyword (Enter to skip)"))
	if f != "" {
		var out []HistoryEntry
		for _, e := range h {
			if strings.Contains(strings.ToLower(e.Operation+" "+e.Target+" "+e.Result), f) {
				out = append(out, e)
			}
		}
		h = out
	}
	if len(h) == 0 {
		warnMsg("No matching records.")
		return
	}
	section(fmt.Sprintf("Records — %d total (last 40 shown)", len(h)))
	start := max(0, len(h)-40)
	var rows [][]string
	for i, e := range h[start:] {
		rows = append(rows, []string{strconv.Itoa(i + 1), e.Timestamp, trunc(e.Operation, 22), trunc(e.Target, 24), trunc(e.Result, 24)})
	}
	table([]string{"#", "Timestamp", "Operation", "Target", "Result"}, rows, []string{cDim, cWhite, cCyan, cDim, cGreen})
	fmt.Println()
	fmt.Print(color("  [»] Clear history? [y/N]: ", cRed))
	if strings.ToLower(strings.TrimSpace(readLine(ctx))) == "y" {
		if err := os.WriteFile(historyFile, []byte("[]"), 0o600); err != nil {
			errMsg("Could not clear: " + err.Error())
		} else {
			okMsg("History cleared.")
		}
	}
}

type Metric struct {
	Name  string   `json:"name"`
	Value string   `json:"value"`
	Raw   *float64 `json:"raw,omitempty"`
	Unit  string   `json:"unit,omitempty"`
	hl    bool
}

type Report struct {
	Tool      string     `json:"tool"`
	Version   string     `json:"version"`
	Test      string     `json:"operation"`
	Target    string     `json:"target,omitempty"`
	Timestamp string     `json:"timestamp"`
	Metrics   []Metric   `json:"metrics"`
	Headers   []string   `json:"table_headers,omitempty"`
	Rows      [][]string `json:"table_rows,omitempty"`
	Body      string     `json:"output,omitempty"`
	Notes     []string   `json:"notes,omitempty"`
	// Copy is what "copy to clipboard" places (defaults to the text report).
	Copy string `json:"-"`
	// SkipPrint suppresses the result tables when the module already showed them.
	SkipPrint bool `json:"-"`
	colorRows [][]string
	exitCode  int // CLI exit status (e.g. 1 when a verification fails)
}

func newReport(test, target string) *Report {
	return &Report{Tool: appName, Version: appVersion, Test: test, Target: target, Timestamp: stamp()}
}

func (r *Report) Add(name, value string) {
	r.Metrics = append(r.Metrics, Metric{Name: name, Value: value})
}

func (r *Report) AddHL(name, value string) {
	r.Metrics = append(r.Metrics, Metric{Name: name, Value: value, hl: true})
}

func (r *Report) AddRaw(name, value string, raw float64, unit string, hl bool) {
	if math.IsNaN(raw) || math.IsInf(raw, 0) {
		raw = 0
	}
	v := raw
	r.Metrics = append(r.Metrics, Metric{Name: name, Value: value, Raw: &v, Unit: unit, hl: hl})
}

func (r *Report) Note(s string) { r.Notes = append(r.Notes, s) }

func (r *Report) SetTable(headers []string, rows [][]string) {
	r.Headers = headers
	r.Rows = make([][]string, len(rows))
	for i, row := range rows {
		r.Rows[i] = make([]string, len(row))
		for j, c := range row {
			r.Rows[i][j] = stripANSI(c)
		}
	}
	r.colorRows = rows
}

func (r *Report) Summary() string {
	var parts []string
	for _, m := range r.Metrics {
		if m.hl {
			parts = append(parts, stripANSI(m.Value))
		}
	}
	if len(parts) == 0 && len(r.Metrics) > 0 {
		parts = append(parts, stripANSI(r.Metrics[0].Value))
	}
	return strings.Join(parts, " / ")
}

func (r *Report) Slug() string {
	s := regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(strings.ToLower(r.Test), "_")
	return strings.Trim(s, "_")
}

func (r *Report) Text() string {
	var b strings.Builder
	line := strings.Repeat("=", 64)
	fmt.Fprintf(&b, "%s\n %s v%s — %s\n %s\n%s\n", line, appName, appVersion, r.Test, appWebsite, line)
	fmt.Fprintf(&b, "Timestamp : %s\n", r.Timestamp)
	if r.Target != "" {
		fmt.Fprintf(&b, "Target    : %s\n", stripANSI(r.Target))
	}
	if len(r.Metrics) > 0 {
		b.WriteString("\n")
		w := 0
		for _, m := range r.Metrics {
			w = max(w, utf8.RuneCountInString(m.Name))
		}
		for _, m := range r.Metrics {
			fmt.Fprintf(&b, "  %s : %s\n", padRight(m.Name, w), stripANSI(m.Value))
		}
	}
	if len(r.Headers) > 0 {
		b.WriteString("\n")
		widths := make([]int, len(r.Headers))
		for i, h := range r.Headers {
			widths[i] = utf8.RuneCountInString(h)
		}
		for _, row := range r.Rows {
			for i, c := range row {
				if i < len(widths) {
					widths[i] = max(widths[i], utf8.RuneCountInString(c))
				}
			}
		}
		cells := make([]string, len(r.Headers))
		for i, h := range r.Headers {
			cells[i] = padRight(h, widths[i])
		}
		b.WriteString("  " + strings.TrimRight(strings.Join(cells, " | "), " ") + "\n")
		for i := range cells {
			cells[i] = strings.Repeat("-", widths[i])
		}
		b.WriteString("  " + strings.Join(cells, "-+-") + "\n")
		for _, row := range r.Rows {
			for i := range cells {
				v := ""
				if i < len(row) {
					v = row[i]
				}
				cells[i] = padRight(v, widths[i])
			}
			b.WriteString("  " + strings.TrimRight(strings.Join(cells, " | "), " ") + "\n")
		}
	}
	if r.Body != "" {
		b.WriteString("\n" + stripANSI(r.Body))
		if !strings.HasSuffix(r.Body, "\n") {
			b.WriteString("\n")
		}
	}
	if len(r.Notes) > 0 {
		b.WriteString("\nNotes:\n")
		for _, n := range r.Notes {
			b.WriteString("  - " + stripANSI(n) + "\n")
		}
	}
	return b.String()
}

func (r *Report) JSON() string {
	c := *r
	c.Metrics = make([]Metric, len(r.Metrics))
	for i, m := range r.Metrics {
		m.Value = stripANSI(m.Value)
		c.Metrics[i] = m
	}
	c.Target = stripANSI(c.Target)
	c.Body = stripANSI(c.Body)
	data, _ := json.MarshalIndent(c, "", "  ")
	return string(data)
}

func (r *Report) Print() {
	if len(r.Metrics) > 0 {
		section("Results — " + r.Test)
		var rows [][]string
		for _, m := range r.Metrics {
			v := m.Value
			if m.hl {
				v = color(stripANSI(v), cGreen+cBold)
			}
			rows = append(rows, []string{m.Name, v})
		}
		table([]string{"Metric", "Value"}, rows, []string{cCyan, cWhite})
	}
	if len(r.Headers) > 0 {
		section("Details")
		rows := r.colorRows
		if rows == nil {
			rows = r.Rows
		}
		table(r.Headers, rows, nil)
	}
	if r.Body != "" {
		section("Output")
		resultBlock(r.Body, 6000)
	}
	if len(r.Notes) > 0 {
		fmt.Println()
		for _, n := range r.Notes {
			hintMsg(n)
		}
	}
}

// finishReport prints the report and offers history/save/clipboard.
func finishReport(r *Report) {
	if r == nil {
		return
	}
	if currentCtx().Err() != nil {
		freshCtx()
	}
	if !r.SkipPrint {
		r.Print()
	}
	logResult(r.Test, r.Target, r.Summary())
	offerSaveReport(r)
	cp := r.Copy
	if cp == "" {
		cp = r.Text()
	}
	offerClipboard(cp)
}

func offerSaveReport(r *Report) {
	fmt.Println()
	if !askYN("Save report to file?", false) {
		return
	}
	fmt.Println()
	ext := map[string]string{"1": ".txt", "2": ".json", "3": ".html"}[menuChoice([][2]string{{"1", "Text  (.txt)"}, {"2", "JSON  (.json)"}, {"3", "HTML  (.html)"}}, "Format")]
	saveToLocation([]byte(r.content(ext)), strings.ToLower(appName)+"_"+r.Slug()+"_"+time.Now().Format("20060102_150405")+ext)
}

// saveToLocation lets the user pick where content is written (OWL save flow).
func saveToLocation(content []byte, defaultName string) string {
	fmt.Println()
	fmt.Println(color("  ┌─ Save Location", cYellow+cBold))
	cwd, _ := os.Getwd()
	fmt.Printf("  %s %s  %s\n", color("[1]", cGreen), color("Default directory", cWhite), color("("+CFG.SaveDir+")", cDim))
	fmt.Printf("  %s %s  %s\n", color("[2]", cGreen), color("Current directory", cWhite), color("("+cwd+")", cDim))
	fmt.Printf("  %s %s     %s\n", color("[3]", cGreen), color("Home directory", cWhite), color("("+homeDir+")", cDim))
	fmt.Printf("  %s %s        %s\n", color("[4]", cGreen), color("Custom path", cWhite), color("(enter full path)", cDim))
	fmt.Println()
	var base string
	switch askDefault("Choose location", "1") {
	case "1":
		base = CFG.SaveDir
	case "2":
		base = cwd
	case "3":
		base = homeDir
	case "4":
		custom := cleanPath(ask("Full save path (file or directory)"))
		if custom == "" {
			errMsg("No path entered.")
			return ""
		}
		if st, err := os.Stat(custom); (err == nil && st.IsDir()) || filepath.Ext(custom) == "" {
			base = custom
		} else {
			if !confirmOverwrite(custom) {
				return ""
			}
			return writeOut(custom, content)
		}
	default:
		warnMsg("Invalid choice — using default directory.")
		base = CFG.SaveDir
	}
	name := askDefault("Filename", defaultName)
	target := filepath.Join(expandHome(base), name)
	if !confirmOverwrite(target) {
		return ""
	}
	return writeOut(target, content)
}

func confirmOverwrite(target string) bool {
	if _, err := os.Stat(target); err == nil {
		fmt.Print(color("  [!] File exists: "+target+". Overwrite? [y/N]: ", cOrange))
		if strings.ToLower(strings.TrimSpace(readLine(currentCtx()))) != "y" {
			infoMsg("Save cancelled.")
			return false
		}
	}
	return true
}

func writeOut(target string, content []byte) string {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		errMsg("Cannot create directory: " + err.Error())
		return ""
	}
	if err := os.WriteFile(target, content, 0o644); err != nil {
		if errors.Is(err, os.ErrPermission) {
			errMsg("Permission denied: " + target)
		} else {
			errMsg("Save failed: " + err.Error())
		}
		return ""
	}
	abs, _ := filepath.Abs(target)
	okMsg("Saved → " + color(abs, cCyan))
	if st, err := os.Stat(target); err == nil {
		infoMsg(fmt.Sprintf("Size: %s bytes", groupDigits(st.Size())))
	}
	return abs
}

func offerClipboard(text string) {
	if !CFG.Clipboard {
		return
	}
	if !askYN("Copy to clipboard?", false) {
		return
	}
	if err := copyToClipboard(text); err != nil {
		errMsg("Clipboard unavailable: " + err.Error())
		return
	}
	okMsg("Copied to clipboard.")
}

func copyToClipboard(text string) error {
	var cands [][]string
	switch runtime.GOOS {
	case "darwin":
		cands = [][]string{{"pbcopy"}}
	default:
		cands = [][]string{{"wl-copy"}, {"xclip", "-selection", "clipboard"}, {"xsel", "--clipboard", "--input"}}
		if os.Getenv("WAYLAND_DISPLAY") == "" {
			cands = append(cands[1:], cands[0])
		}
	}
	var last error = errors.New("no clipboard tool found (install xclip, xsel or wl-clipboard)")
	for _, c := range cands {
		if _, err := exec.LookPath(c[0]); err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, c[0], c[1:]...)
		cmd.Stdin = strings.NewReader(text)
		err := cmd.Run()
		cancel()
		if err == nil {
			return nil
		}
		last = err
	}
	return last
}
