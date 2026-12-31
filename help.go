package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"OImageScan inspects a container image saved as a tarball (docker save -o img.tar IMAGE, or an OCI layout) without a Docker daemon. It reads the manifest and config, lists the layers with their sizes, reconstructs the build history (an approximate Dockerfile), and scans the contents of every layer for risky files.",
	"The risky-file scan flags setuid/setgid binaries, world-writable files, secret and credential files (.env, .netrc, .npmrc, .dockercfg, private keys), SSH material and leaked shell history. Everything is read with the Go standard library (tar + gzip + json).",
}

var owlHelpFlow = []string{
	"First export an image to a tar:  docker save -o app.tar your/image:tag . Then type an option number; each one asks for the tar path; Enter keeps the last one. [H] opens this help, [0] or q quits.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "Image summary: repo tags, config blob, layer count, architecture, OS, user, working dir, entrypoint and command. Warns if the image runs as root."},
	{"2", "List layers: each layer's (shortened) digest and size, plus the total."},
	{"3", "Build history: the reconstructed build steps from the image config, flagging any step whose command contains a password/secret/token/api_key."},
	{"4", "Risky-file scan: walks the files inside every layer and flags setuid/setgid binaries, world-writable files, private keys, credential files, SSH material and shell history."},
	{"5", "Save report: every section in one file; the ending chooses html, json, csv or txt."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "A secret added in an early layer stays in the image even if a later layer deletes it. The content scan sees it; the running container may not show it."},
	{"*", "Running as root is the most common finding. Add a USER line to your Dockerfile and rebuild."},
	{"*", "On the CLI, --input runs all four sections at once; add --scan (or --summary/--layers/--history) to limit the output. Try --demo to see a full report on a synthetic image."},
}

func owlHelpCLI() { usage() }
