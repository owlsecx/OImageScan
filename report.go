package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Report — everything about one archive, for the screen and for files
// ---------------------------------------------------------------------------

type layerInfo struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	Entries int    `json:"entries,omitempty"`
	Err     string `json:"error,omitempty"`
}

type stepInfo struct {
	Command string `json:"command"`
	Secret  bool   `json:"possible_secret,omitempty"`
}

type imageReport struct {
	Tags       []string    `json:"tags"`
	Config     string      `json:"config"`
	ConfigErr  string      `json:"config_error,omitempty"`
	Arch       string      `json:"architecture"`
	OS         string      `json:"os"`
	Created    string      `json:"created"`
	User       string      `json:"user"`
	Root       bool        `json:"runs_as_root"`
	WorkingDir string      `json:"working_dir"`
	Entrypoint []string    `json:"entrypoint"`
	Cmd        []string    `json:"cmd"`
	Layers     []layerInfo `json:"layers"`
	History    []stepInfo  `json:"history"`
	Risks      []risk      `json:"risks"`
	Scanned    bool        `json:"content_scanned"`
}

type report struct {
	Tool      string        `json:"tool"`
	Version   string        `json:"version"`
	Generated string        `json:"generated"`
	Archive   string        `json:"archive"`
	Images    []imageReport `json:"images"`
}

var riskOrder = map[string]int{"high": 0, "medium": 1, "info": 2}

// words that name a secret when a value follows them
var secretStep = regexp.MustCompile(`(?i)(pass(word|wd)?|secret|token|api_?key|access_?key|credential)[A-Z0-9_]*\s*[=:]\s*["']?[^\s"'$]{3,}|--password[= ]\S+`)

func buildReport(p string, scan bool) (*report, error) {
	a, err := readArchive(p)
	if err != nil {
		return nil, err
	}
	ims, err := a.images()
	if err != nil {
		return nil, err
	}
	var content map[string]*layerResult
	if scan {
		if content, err = a.scanLayers(ims); err != nil {
			return nil, err
		}
	}
	rep := &report{Tool: APPNAME, Version: VERSION, Generated: time.Now().UTC().Format(time.RFC3339), Archive: p}
	for _, im := range ims {
		c := im.cfg.Config
		user := strings.Split(c.User, ":")[0]
		ir := imageReport{Tags: im.RepoTags, Config: im.Config, ConfigErr: im.cfgErr, Arch: im.cfg.Architecture, OS: im.cfg.OS, Created: im.cfg.Created,
			User: c.User, Root: im.cfgErr == "" && (user == "" || user == "root" || user == "0"), WorkingDir: c.WorkingDir, Entrypoint: c.Entrypoint, Cmd: c.Cmd,
			Layers: []layerInfo{}, History: []stepInfo{}, Risks: []risk{}, Scanned: scan}
		for _, l := range im.Layers {
			n := a.real(l)
			li := layerInfo{Name: l, Size: a.sizes[n]}
			if _, ok := a.sizes[n]; !ok {
				li.Err = "not in the archive"
			}
			if lr := content[n]; lr != nil {
				li.Entries, li.Err = lr.Entries, lr.Err
				ir.Risks = append(ir.Risks, lr.Risks...)
			}
			ir.Layers = append(ir.Layers, li)
		}
		sort.SliceStable(ir.Risks, func(i, j int) bool {
			x, y := ir.Risks[i], ir.Risks[j]
			if x.Severity != y.Severity {
				return riskOrder[x.Severity] < riskOrder[y.Severity]
			}
			return x.Why < y.Why
		})
		for _, h := range im.cfg.History {
			cmd := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(h.CreatedBy, "/bin/sh -c #(nop) "), "/bin/sh -c "))
			ir.History = append(ir.History, stepInfo{cmd, secretStep.MatchString(cmd)})
		}
		rep.Images = append(rep.Images, ir)
	}
	return rep, nil
}

// incomplete tells whether a layer could not be read to its end.
func (r *report) incomplete() bool {
	for _, im := range r.Images {
		for _, l := range im.Layers {
			if l.Err != "" {
				return true
			}
		}
	}
	return false
}

func (im imageReport) name() string {
	if len(im.Tags) > 0 {
		return strings.Join(im.Tags, ", ")
	}
	return "untagged image"
}

func (im imageReport) facts() [][]string {
	return [][]string{{"Repo tags", orDash(strings.Join(im.Tags, ", "))}, {"Config blob", im.Config}, {"Layers", strconv.Itoa(len(im.Layers))},
		{"Architecture", orDash(im.Arch)}, {"OS", orDash(im.OS)}, {"Created", orDash(im.Created)}, {"User", orDash(im.User)},
		{"WorkingDir", orDash(im.WorkingDir)}, {"Entrypoint", orDash(strings.Join(im.Entrypoint, " "))}, {"Cmd", orDash(strings.Join(im.Cmd, " "))}}
}

const rootNote = "Image runs as ROOT (no USER set) — consider a non-root user."

func exportText(r *report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s — %s\nArchive: %s\n", APPNAME, VERSION, r.Generated, r.Archive)
	for _, im := range r.Images {
		fmt.Fprintf(&b, "\n== %s\n", im.name())
		for _, f := range im.facts() {
			fmt.Fprintf(&b, "  %-13s %s\n", f[0], f[1])
		}
		if im.ConfigErr != "" {
			b.WriteString("  ! " + im.ConfigErr + "\n")
		} else if im.Root {
			b.WriteString("  ! " + rootNote + "\n")
		}
		b.WriteString("Layers\n")
		for i, l := range im.Layers {
			fmt.Fprintf(&b, "  %3d  %-28s %10s  %s\n", i+1, shortID(l.Name), humanSize(l.Size), l.Err)
		}
		b.WriteString("Build history\n")
		for _, h := range im.History {
			note := ""
			if h.Secret {
				note = "   ! possible secret"
			}
			b.WriteString("  " + h.Command + note + "\n")
		}
		if im.Scanned {
			fmt.Fprintf(&b, "Risky files (%d)\n", len(im.Risks))
			for _, x := range im.Risks {
				fmt.Fprintf(&b, "  [%s] %s  %s  (%s)\n", x.Severity, x.Why, x.Path, x.Layer)
			}
		}
	}
	return b.String()
}

func exportHTML(r *report) string {
	e := html.EscapeString
	body := ""
	for _, im := range r.Images {
		n, total, secrets := map[string]int{}, int64(0), 0
		for _, x := range im.Risks {
			n[x.Severity]++
		}
		for _, l := range im.Layers {
			total += l.Size
		}
		steps := [][]string{}
		for _, h := range im.History {
			mark := ""
			if h.Secret {
				secrets++
				mark = htmlChip("possible secret", "high")
			}
			steps = append(steps, []string{e(h.Command), mark})
		}
		if len(r.Images) > 1 {
			body += "<h2>" + e(im.name()) + "</h2>"
		}
		body += htmlTiles([][3]string{{"Layers", strconv.Itoa(len(im.Layers)), humanSize(total)}, {"High", strconv.Itoa(n["high"]), "risky files"},
			{"Medium", strconv.Itoa(n["medium"]), "risky files"}, {"History", strconv.Itoa(secrets), "steps with a possible secret"}})
		rows := [][]string{}
		for _, f := range im.facts() {
			rows = append(rows, []string{e(f[0]), e(f[1])})
		}
		if im.ConfigErr != "" {
			rows = append(rows, []string{"Problem", e(im.ConfigErr)})
		} else if im.Root {
			rows = append(rows, []string{"Note", e(rootNote)})
		}
		body += "<h2>Image</h2>" + htmlTable([]string{"Field", "Value"}, rows, false)
		if len(im.Risks) > 0 {
			rows = [][]string{}
			for _, x := range im.Risks {
				rows = append(rows, []string{htmlChip(x.Severity, x.Severity), e(x.Why), e(x.Path), e(x.Layer)})
			}
			body += "<h2>Risky files</h2>" + htmlSearch("Filter by path or reason…") + htmlTable([]string{"Severity", "Reason", "Path", "Layer"}, rows, true)
		}
		rows = [][]string{}
		for i, l := range im.Layers {
			rows = append(rows, []string{strconv.Itoa(i + 1), e(l.Name), humanSize(l.Size), strconv.Itoa(l.Entries), e(l.Err)})
		}
		body += "<h2>Layers</h2>" + htmlTable([]string{"#", "Layer", "Size", "Files", "Problem"}, rows, false)
		if len(steps) > 0 {
			body += "<h2>Build history</h2>" + htmlTable([]string{"Step", ""}, steps, false)
		}
	}
	note := ""
	if r.incomplete() {
		note = "at least one layer could not be read completely, see Layers"
	}
	return htmlPage(APPNAME, VERSION, AUTHOR+" · "+WEBSITE, "container image report", [][2]string{{"Archive", r.Archive}, {"Generated", r.Generated}}, body, note)
}

// save writes the report; the format comes from --format or the file ending.
func save(r *report, format, output string) error {
	if format == "" {
		format = strings.TrimPrefix(strings.ToLower(path.Ext(output)), ".")
		if format != "json" && format != "html" && format != "htm" && format != "csv" {
			format = "txt"
		}
	}
	var text string
	switch strings.ToLower(format) {
	case "txt", "text":
		text = exportText(r)
	case "html", "htm":
		text = exportHTML(r)
	case "json":
		b, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			return err
		}
		text = string(b) + "\n"
	case "csv":
		var b strings.Builder
		w := csv.NewWriter(&b)
		_ = w.Write([]string{"image", "severity", "reason", "path", "layer"})
		for _, im := range r.Images {
			for _, x := range im.Risks {
				_ = w.Write([]string{im.name(), x.Severity, x.Why, x.Path, x.Layer})
			}
		}
		w.Flush()
		text = b.String()
	default:
		return fmt.Errorf("unknown format %q (txt|json|csv|html)", format)
	}
	if output == "" || output == "-" {
		fmt.Print(text)
		return nil
	}
	return os.WriteFile(output, []byte(text), 0o644)
}
