package main

import (
	"fmt"
	"strconv"
	"strings"
)

func shortID(s string) string {
	s = strings.TrimSuffix(s, "/layer.tar")
	s = strings.TrimPrefix(s, "blobs/sha256/")
	s = strings.TrimSuffix(s, ".tar")
	if len(s) > 24 {
		return s[:24] + "..."
	}
	return s
}

func humanSize(n int64) string {
	units := []string{"B", "KB", "MB", "GB", "TB"}
	f := float64(n)
	i := 0
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	return fmt.Sprintf("%.1f %s", f, units[i])
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// ---------------------------------------------------------------------------
// Renderers (shared by TUI + CLI)
// ---------------------------------------------------------------------------

func renderSummary(im imageReport) {
	okMsg("Image manifest loaded")
	fmt.Println()
	table([]string{"Field", "Value"}, im.facts())
	if im.ConfigErr != "" {
		fmt.Println()
		errMsg(im.ConfigErr)
	} else if im.Root {
		fmt.Println()
		warnMsg(rootNote)
	}
}

func renderLayers(im imageReport) {
	info(fmt.Sprintf("%d layer(s)", len(im.Layers)))
	fmt.Println()
	rows := [][]string{}
	var total int64
	for i, l := range im.Layers {
		total += l.Size
		rows = append(rows, []string{strconv.Itoa(i + 1), shortID(l.Name), humanSize(l.Size), l.Err})
	}
	table([]string{"#", "Layer", "Size", ""}, rows)
	fmt.Println()
	info("Total layer bytes: " + humanSize(total))
}

func renderHistory(im imageReport) {
	info("Build history (Dockerfile reconstruction)")
	fmt.Println()
	if len(im.History) == 0 {
		warnMsg("no history recorded in the image config")
		return
	}
	for _, h := range im.History {
		cmd := []rune(strings.Join(strings.Fields(h.Command), " "))
		if len(cmd) > 100 {
			cmd = append(cmd[:100], []rune("...")...)
		}
		fmt.Println("  " + col("▸", CY) + " " + col(string(cmd), W))
		if h.Secret {
			warnMsg("    ^ possible secret in build layer")
		}
	}
}

func renderRisks(im imageReport) {
	entries, unread := 0, 0
	for _, l := range im.Layers {
		entries += l.Entries
		if l.Err != "" {
			unread++
			errMsg("Layer " + shortID(l.Name) + ": " + l.Err)
		}
	}
	info(fmt.Sprintf("Scanned %d file entries across %d layer(s)", entries, len(im.Layers)-unread))
	fmt.Println()
	if len(im.Risks) == 0 {
		if unread == 0 {
			okMsg("No risky files detected.")
		} else {
			warnMsg("Nothing found in what could be read; the scan is not complete.")
		}
		return
	}
	rows := [][]string{}
	for _, r := range im.Risks {
		if len(rows) >= 300 {
			break
		}
		rows = append(rows, []string{strings.ToUpper(r.Severity), r.Why, r.Path, r.Layer})
	}
	table([]string{"Severity", "Risk", "Path", "Layer"}, rows)
	fmt.Println()
	if n := len(im.Risks) - len(rows); n > 0 {
		info(fmt.Sprintf("%d more: save the report with --output FILE", n))
	}
	warnMsg(fmt.Sprintf("%d risky file(s) flagged.", len(im.Risks)))
}
