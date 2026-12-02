package main

import (
	"fmt"
	"sort"
	"strings"
)

func shortID(s string) string {
	s = strings.TrimSuffix(s, "/layer.tar")
	s = strings.TrimPrefix(s, "blobs/sha256/")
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

func renderSummary(p string, m *manifestEntry, cfg imageConfig) {
	okMsg("Image manifest loaded")
	fmt.Println()
	table([]string{"Field", "Value"}, [][]string{
		{"Repo tags", orDash(strings.Join(m.RepoTags, ", "))},
		{"Config blob", m.Config},
		{"Layers", fmt.Sprintf("%d", len(m.Layers))},
		{"Architecture", orDash(cfg.Architecture)},
		{"OS", orDash(cfg.OS)},
		{"Created", orDash(cfg.Created)},
		{"User", orDash(cfg.Config.User)},
		{"WorkingDir", orDash(cfg.Config.WorkingDir)},
		{"Entrypoint", orDash(strings.Join(cfg.Config.Entrypoint, " "))},
		{"Cmd", orDash(strings.Join(cfg.Config.Cmd, " "))},
	})
	if cfg.Config.User == "" || cfg.Config.User == "root" || cfg.Config.User == "0" {
		fmt.Println()
		warnMsg("Image runs as ROOT (no USER set) — consider a non-root user.")
	}
}

func renderLayers(p string, m *manifestEntry) {
	sizes := layerSizes(p)
	info(fmt.Sprintf("%d layer(s)", len(m.Layers)))
	fmt.Println()
	rows := [][]string{}
	var total int64
	for i, l := range m.Layers {
		sz := sizes[strings.TrimPrefix(l, "./")]
		total += sz
		rows = append(rows, []string{fmt.Sprintf("%d", i+1), shortID(l), humanSize(sz)})
	}
	table([]string{"#", "Layer", "Size"}, rows)
	fmt.Println()
	info("Total layer bytes: " + humanSize(total))
}

func renderHistory(cfg imageConfig) {
	info("Build history (Dockerfile reconstruction)")
	fmt.Println()
	if len(cfg.History) == 0 {
		warnMsg("no history recorded in the image config")
		return
	}
	for _, h := range cfg.History {
		cmd := h.CreatedBy
		cmd = strings.TrimPrefix(cmd, "/bin/sh -c #(nop) ")
		cmd = strings.TrimPrefix(cmd, "/bin/sh -c ")
		cmd = strings.TrimSpace(cmd)
		if len(cmd) > 100 {
			cmd = cmd[:100] + "..."
		}
		fmt.Println("  " + col("▸", CY) + " " + col(cmd, W))
		low := strings.ToLower(cmd)
		if strings.Contains(low, "password") || strings.Contains(low, "secret") || strings.Contains(low, "token") || strings.Contains(low, "api_key") {
			warnMsg("    ^ possible secret in build layer")
		}
	}
}

func renderRisks(risks []risk, entries, nlayers int) {
	info(fmt.Sprintf("Scanned %d file entries across %d layer(s)", entries, nlayers))
	fmt.Println()
	if len(risks) == 0 {
		okMsg("No risky files detected.")
		return
	}
	sort.Slice(risks, func(i, j int) bool { return risks[i].why < risks[j].why })
	rows := [][]string{}
	for _, r := range risks {
		if len(rows) >= 300 {
			break
		}
		rows = append(rows, []string{r.layer, r.why, r.path})
	}
	table([]string{"Layer", "Risk", "Path"}, rows)
	fmt.Println()
	warnMsg(fmt.Sprintf("%d risky file(s) flagged.", len(risks)))
}
