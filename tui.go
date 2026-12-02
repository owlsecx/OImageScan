package main

import (
	"fmt"
	"os"
	"strings"
)

// ---------------------------------------------------------------------------
// Interactive handlers
// ---------------------------------------------------------------------------

var imgPath string

func askImage() bool {
	if imgPath != "" {
		if _, err := os.Stat(imgPath); err == nil {
			return true
		}
	}
	p := strings.TrimSpace(prompt("path to image tar (docker save -o img.tar ...)"))
	if p == "" {
		return false
	}
	if _, err := os.Stat(p); err != nil {
		errMsg(err.Error())
		return false
	}
	imgPath = p
	return true
}

func withImage(render func(m *manifestEntry, cfg imageConfig)) {
	clear()
	banner()
	if !askImage() {
		pause()
		return
	}
	m, err := loadManifest(imgPath)
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	cfg := loadConfig(imgPath, m)
	clear()
	banner()
	render(m, cfg)
	pause()
}

func doSummary() {
	withImage(func(m *manifestEntry, cfg imageConfig) { header("Image Summary"); renderSummary(imgPath, m, cfg) })
}

func doLayers() {
	withImage(func(m *manifestEntry, cfg imageConfig) { header("Layers"); renderLayers(imgPath, m) })
}

func doHistory() {
	withImage(func(m *manifestEntry, cfg imageConfig) { header("Build History"); renderHistory(cfg) })
}

func doScan() {
	withImage(func(m *manifestEntry, cfg imageConfig) {
		header("Risky-File Scan")
		risks, entries, err := scanRisks(imgPath, m)
		if err != nil {
			errMsg(err.Error())
			return
		}
		renderRisks(risks, entries, len(m.Layers))
	})
}

// ---------------------------------------------------------------------------
// Interactive menu
// ---------------------------------------------------------------------------

func menu(title string, items [][2]string) string {
	clear()
	banner()
	fmt.Println("  " + col("⬡  "+title, B+CY))
	fmt.Println()
	for i, it := range items {
		fmt.Println("  " + col(pad(fmt.Sprintf("[%d]", i+1), 4), CY+B) + "  " +
			col(pad(it[0], 24), W) + col("─ "+it[1], DIM))
	}
	fmt.Println()
	fmt.Println("  " + col(pad("[H]", 4), YLW+B) + "  " + col(pad("Help & Usage", 24), W) + col("─ How to use, every option, CLI flags & examples", DIM))
	fmt.Println("  " + col(pad("[0]", 4), R+B) + "  " + col(pad("Exit", 24), W) + col("─ Quit "+APPNAME, DIM))
	fmt.Println()
	rule()
	return prompt("Select option")
}

func interactive() {
	for {
		c := menu("Main Menu", [][2]string{
			{"Image summary", "manifest + config, root-user check"},
			{"List layers", "layer digests with sizes"},
			{"Build history", "Dockerfile reconstruction + secrets"},
			{"Risky-file scan", "setuid / world-writable / secrets / ssh"},
		})
		switch strings.ToLower(c) {
		case "1":
			doSummary()
		case "2":
			doLayers()
		case "3":
			doHistory()
		case "4":
			doScan()
		case "h", "help", "?":
			tuiHelp()
		case "0", "00", "q", "exit", "":
			clear()
			okMsg("Goodbye — owlsec.org")
			return
		default:
			warnMsg("unknown selection")
			pause()
		}
	}
}
