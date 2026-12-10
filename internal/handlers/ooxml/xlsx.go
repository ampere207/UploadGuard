package ooxml

import (
	"encoding/xml"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/ampere207/uploadguard/internal/ingest"
	"github.com/ampere207/uploadguard/internal/verdict"
)

// Spreadsheet bounds beyond the policy's max_cells.
const (
	maxSheets        = 1024
	maxSharedStrings = 2_000_000
	maxColumns       = 16384 // XFD
	maxRows          = 1_048_576
)

type sheetRef struct {
	name, state, rid string
}

// colIndex parses the column letters of a cell reference ("BC12" → 54).
func colIndex(ref string) (int, int, bool) {
	col, i := 0, 0
	for ; i < len(ref) && ref[i] >= 'A' && ref[i] <= 'Z'; i++ {
		col = col*26 + int(ref[i]-'A'+1)
		if col > maxColumns {
			return 0, 0, false
		}
	}
	row, err := strconv.Atoi(ref[i:])
	if i == 0 || err != nil || row < 1 || row > maxRows {
		return 0, 0, false
	}
	return col, row, true
}

func colName(c int) string {
	s := ""
	for c > 0 {
		c--
		s = string(rune('A'+c%26)) + s
		c /= 26
	}
	return s
}

func (p *pkg) sharedStrings(path string) ([]string, error) {
	data, ok := p.parts[path]
	if !ok {
		return nil, nil
	}
	var out []string
	var cur strings.Builder
	inSI, inT, inRPh := false, false, false
	err := walkXML(data, func(tok xml.Token) error {
		switch e := tok.(type) {
		case xml.StartElement:
			switch e.Name.Local {
			case "si":
				inSI = true
				cur.Reset()
			case "t":
				inT = inSI
			case "rPh":
				inRPh = true // phonetic hints are not cell text
			}
		case xml.EndElement:
			switch e.Name.Local {
			case "si":
				inSI = false
				if len(out) >= maxSharedStrings {
					return fail(verdict.OOXMLLimits, "too many shared strings")
				}
				out = append(out, cur.String())
			case "t":
				inT = false
			case "rPh":
				inRPh = false
			}
		case xml.CharData:
			if inT && !inRPh {
				cur.Write(e)
			}
		}
		return nil
	})
	return out, err
}

type sheetData struct {
	rows       map[int]map[int]string
	maxRow     int
	maxCol     int
	formulas   int
	hiddenRows int
	hiddenCols int
	hiddenData bool // a hidden row/column held a value
}

// readSheet streams one worksheet: cached values only (<v>, inline strings), formulas
// counted but never extracted, hidden rows/columns excluded unless configured.
func (p *pkg) readSheet(data []byte, ss []string, cells *int) (*sheetData, error) {
	sd := &sheetData{rows: map[int]map[int]string{}}
	hiddenCol := map[int]bool{}
	var (
		row, nextRow, nextCol, col int
		rowHidden                  bool
		typ                        string
		inV, inIS, inT, hasF       bool
		val                        strings.Builder
	)
	err := walkXML(data, func(tok xml.Token) error {
		switch e := tok.(type) {
		case xml.StartElement:
			switch e.Name.Local {
			case "col":
				h, _ := attr(e, "hidden")
				if h == "1" || h == "true" {
					lo, _ := attr(e, "min")
					hi, _ := attr(e, "max")
					a, err1 := strconv.Atoi(lo)
					b, err2 := strconv.Atoi(hi)
					if err1 != nil || err2 != nil || a < 1 || b < a || b > maxColumns {
						return fail(verdict.OOXMLMalformed, "bad column range")
					}
					for i := a; i <= b; i++ {
						hiddenCol[i] = true
					}
					sd.hiddenCols += b - a + 1
				}
			case "row":
				nextRow++
				if r, ok := attr(e, "r"); ok {
					n, err := strconv.Atoi(r)
					if err != nil || n < 1 || n > maxRows {
						return fail(verdict.OOXMLMalformed, "bad row index")
					}
					nextRow = n
				}
				row, nextCol = nextRow, 0
				h, _ := attr(e, "hidden")
				rowHidden = h == "1" || h == "true"
				if rowHidden {
					sd.hiddenRows++
				}
			case "c":
				nextCol++
				col = nextCol
				if r, ok := attr(e, "r"); ok {
					c, rr, ok := colIndex(r)
					if !ok || rr != row {
						return fail(verdict.OOXMLMalformed, "bad cell reference")
					}
					col, nextCol = c, c
				}
				typ, _ = attr(e, "t")
				hasF = false
				val.Reset()
				if *cells++; *cells > p.c.MaxCells {
					return fail(verdict.OOXMLLimits, "cell budget exceeded")
				}
			case "f":
				hasF = true
			case "v":
				inV = true
			case "is":
				inIS = true
			case "t":
				inT = inIS
			}
		case xml.EndElement:
			switch e.Name.Local {
			case "v":
				inV = false
			case "is":
				inIS = false
			case "t":
				inT = false
			case "c":
				if hasF {
					sd.formulas++
				}
				v := val.String()
				switch typ {
				case "s":
					i, err := strconv.Atoi(strings.TrimSpace(v))
					if err != nil || i < 0 || i >= len(ss) {
						return fail(verdict.OOXMLMalformed, "bad shared string index")
					}
					v = ss[i]
				case "b":
					v = map[bool]string{true: "TRUE", false: "FALSE"}[strings.TrimSpace(v) == "1"]
				}
				if v == "" {
					return nil
				}
				if (rowHidden || hiddenCol[col]) && !p.c.IncludeHidden {
					sd.hiddenData = true
					return nil
				}
				if sd.rows[row] == nil {
					sd.rows[row] = map[int]string{}
				}
				sd.rows[row][col] = v
				sd.maxRow, sd.maxCol = max(sd.maxRow, row), max(sd.maxCol, col)
			}
		case xml.CharData:
			if inV || inT {
				val.Write(e)
			}
		}
		return nil
	})
	return sd, err
}

func (sd *sheetData) tsv() string {
	rows := make([]int, 0, len(sd.rows))
	for r := range sd.rows {
		rows = append(rows, r)
	}
	sort.Ints(rows)
	var b strings.Builder
	for _, r := range rows {
		cells := sd.rows[r]
		last := 0
		for c := range cells {
			last = max(last, c)
		}
		for c := 1; c <= last; c++ {
			if c > 1 {
				b.WriteByte('\t')
			}
			// Tabs/newlines inside values would break the TSV shape.
			b.WriteString(strings.NewReplacer("\t", " ", "\n", " ", "\r", " ").Replace(cells[c]))
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func (p *pkg) xlsx(b *ingest.Builder) error {
	wb, ok := p.parts["xl/workbook.xml"]
	if !ok {
		return fail(verdict.OOXMLMalformed, "missing xl/workbook.xml")
	}
	var sheets []sheetRef
	if err := walkXML(wb, func(tok xml.Token) error {
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "sheet" {
			return nil
		}
		if len(sheets) >= maxSheets {
			return fail(verdict.OOXMLLimits, "too many sheets")
		}
		var s sheetRef
		s.name, _ = attr(se, "name")
		s.state, _ = attr(se, "state")
		s.rid, _ = attr(se, "id") // r:id
		sheets = append(sheets, s)
		return nil
	}); err != nil {
		return err
	}
	rels, err := p.relTargets("xl/workbook.xml")
	if err != nil {
		return err
	}
	ss, err := p.sharedStrings("xl/sharedStrings.xml")
	if err != nil {
		return err
	}
	cells, formulas := 0, 0
	for i, s := range sheets {
		name := ingest.Normalize(s.name, true, ingest.Stripped{})
		if len(name) > 64 {
			name = name[:64]
		}
		if s.state == "hidden" || s.state == "veryHidden" {
			if !p.c.IncludeHidden {
				b.AddRemoved(ingest.Removed{Category: "hidden_sheet", Name: name, State: s.state}, true)
				continue
			}
		}
		target, ok := rels[s.rid]
		data, ok2 := p.parts[target]
		if !ok || !ok2 {
			continue // chartsheets/dialog sheets have no cells
		}
		sd, err := p.readSheet(data, ss, &cells)
		if err != nil {
			return err
		}
		formulas += sd.formulas
		var flags []string
		if sd.formulas > 0 {
			flags = append(flags, fmt.Sprintf("formulas_present:%d", sd.formulas))
		}
		if sd.hiddenData {
			b.AddRemoved(ingest.Removed{Category: "hidden_rows_columns", Count: sd.hiddenRows + sd.hiddenCols,
				Locator: map[string]any{"sheet": name}}, true)
		}
		if sd.maxRow == 0 {
			continue
		}
		rng := fmt.Sprintf("A1:%s%d", colName(sd.maxCol), sd.maxRow)
		b.AddText(fmt.Sprintf("sheet%d:%s", i+1, rng), "sheet_range",
			map[string]any{"sheet": name, "range": rng}, sd.tsv(), flags...)
	}
	p.flags["formulas"] = formulas
	p.flags["cells"] = cells
	return nil
}
