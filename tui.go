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

// askImage asks every time; Enter keeps the image of the last action.
func askImage() bool {
	label := "path to image tar (docker save -o img.tar ...)"
	if imgPath != "" {
		label = "path to image tar (Enter = " + imgPath + ")"
	}
	p := strings.TrimSpace(prompt(label))
	if p == "" {
		p = imgPath
	}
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

func withImage(scan bool, render func(r *report)) {
	clear()
	banner()
	if askImage() {
		r, err := buildReport(imgPath, scan)
		if err != nil {
			errMsg(err.Error())
		} else {
			render(r)
		}
	}
	pause()
}

func eachImage(title string, show func(im imageReport)) func(r *report) {
	return func(r *report) {
		for _, im := range r.Images {
			header(title)
			if len(r.Images) > 1 {
				info(im.name())
			}
			show(im)
		}
	}
}

func doSummary() { withImage(false, eachImage("Image Summary", renderSummary)) }

func doLayers() { withImage(false, eachImage("Layers", renderLayers)) }

func doHistory() { withImage(false, eachImage("Build History", renderHistory)) }

func doScan() { withImage(true, eachImage("Risky-File Scan", renderRisks)) }

func doSave() {
	withImage(true, func(r *report) {
		out := prompt("save report as (.html .json .csv .txt)")
		if out == "" {
			return
		}
		if err := save(r, "", out); err != nil {
			errMsg(err.Error())
			return
		}
		okMsg("Report: " + out)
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
			{"Save report", "all sections as html · json · csv · txt"},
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
		case "5":
			doSave()
		case "h", "help", "?":
			tuiHelp()
		case "0", "00", "q", "exit", "":
			okMsg("Goodbye — owlsec.org")
			return
		default:
			warnMsg("unknown selection")
			pause()
		}
	}
}
