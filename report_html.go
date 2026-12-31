package main

import (
	"fmt"
	"html"
	"path/filepath"
	"strings"
)

// HTML renders the report as one self-contained page; every text is escaped.
func (r *Report) HTML() string {
	e := func(s string) string { return html.EscapeString(stripANSI(s)) }
	var tiles [][3]string
	facts := [][]string{}
	for _, m := range r.Metrics {
		if v := stripANSI(m.Value); m.hl && len([]rune(v)) <= 28 && len(tiles) < 6 {
			tiles = append(tiles, [3]string{m.Name, v, m.Unit})
		} else {
			facts = append(facts, []string{e(m.Name), e(v)})
		}
	}
	body := ""
	if len(tiles) > 0 {
		body += htmlTiles(tiles)
	}
	if len(facts) > 0 {
		body += "<h2>Summary</h2>" + htmlTable([]string{"Name", "Value"}, facts, false)
	}
	if len(r.Rows) > 0 {
		rows := [][]string{}
		for _, row := range r.Rows {
			cells := make([]string, len(r.Headers))
			for i := range cells {
				if i < len(row) {
					cells[i] = e(row[i])
				}
			}
			rows = append(rows, cells)
		}
		body += "<h2>Details</h2>" + htmlSearch("Filter the table…") + htmlTable(r.Headers, rows, true)
	}
	if r.Body != "" {
		body += "<h2>Output</h2><pre>" + e(r.Body) + "</pre>"
	}
	return htmlPage(appName, appVersion, appAuthor+" · "+appWebsite, r.Test,
		[][2]string{{"Target", stripANSI(r.Target)}, {"Time", r.Timestamp}}, body, stripANSI(strings.Join(r.Notes, " ")))
}

// content is the report in the format of the file ending.
func (r *Report) content(file string) string {
	switch strings.ToLower(filepath.Ext(file)) {
	case ".json":
		return r.JSON()
	case ".html", ".htm":
		return r.HTML()
	}
	return r.Text()
}

// SetLong is SetTable for tables that may be long: the screen shows the first
// lines, a saved report holds all of them.
func (r *Report) SetLong(headers []string, rows [][]string, onScreen int) {
	r.SetTable(headers, rows)
	if len(rows) > onScreen {
		r.colorRows = rows[:onScreen]
		r.Note(fmt.Sprintf("The screen shows %d of %s rows, a saved report all of them.", onScreen, groupDigits(int64(len(rows)))))
	}
}
