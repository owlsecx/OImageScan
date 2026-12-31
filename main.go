// ============================================================
//
//	OImageScan — Container Image / Layer Inspector
//	Author  : khaled.s.haddad
//	Website : owlsec.org
//	Language: Go (stdlib only, CGO disabled, static build) — OWL suite
//
//	Reads a "docker save" (or OCI) image tarball entirely with the
//	standard library: archive/tar for the outer archive and each
//	layer, compress/gzip for gzipped layers, encoding/json for
//	manifest.json and the image config. Reports the manifest and
//	config, per-layer sizes, a reconstructed build history, and a
//	content scan for risky files (setuid/setgid, world-writable,
//	secrets, SSH material, shell history). No Docker daemon needed.
//
// ============================================================
package main

import (
	"flag"
	"fmt"
	"os"
)

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

func usage() {
	banner()
	sec := func(t string) { fmt.Println("  " + col(t, CY+B)) }
	sec("USAGE")
	fmt.Println("    " + APPNAME + " [flags]            (no flags → interactive TUI)")
	fmt.Println()
	sec("DESCRIPTION")
	fmt.Println("    Inspect a 'docker save' / OCI image tarball offline: manifest + config,")
	fmt.Println("    per-layer sizes, reconstructed build history, and a risky-file content scan.")
	fmt.Println("    No Docker daemon required — it reads the tar directly.")
	fmt.Println()
	sec("INPUT")
	fmt.Println("    --input FILE      image archive: docker save -o img.tar IMAGE, or an OCI layout as tar")
	fmt.Println()
	sec("SECTIONS (default: all)")
	fmt.Println("    --summary         manifest + config only")
	fmt.Println("    --layers          layer sizes only")
	fmt.Println("    --history         build history only")
	fmt.Println("    --scan            risky-file scan only")
	fmt.Println()
	sec("REPORT")
	fmt.Println("    --output FILE     save every section to FILE; the ending gives the format")
	fmt.Println("    --format FMT      txt | json | csv | html")
	fmt.Println()
	sec("GENERAL")
	fmt.Println("    --no-color  --demo  --selftest  --version  -h/--help")
	fmt.Println()
	sec("EXAMPLES")
	fmt.Println("    docker save -o nginx.tar nginx:latest && " + APPNAME + " --input nginx.tar")
	fmt.Println("    " + APPNAME + " --input app.tar --scan")
	fmt.Println("    " + APPNAME + " --input app.tar --summary --history")
	fmt.Println("    " + APPNAME + " --input app.tar --output app.html")
	fmt.Println("    " + APPNAME + " --demo")
	fmt.Println()
	fmt.Println("    Exit codes: 0 done · 1 error, or a layer that could not be read · 2 wrong option")
	fmt.Println()
	rule()
}

func analyzeAll(p string, summary, layers, history, scan bool, format, output string) int {
	r, err := buildReport(p, scan)
	if err != nil {
		errMsg(err.Error())
		return 1
	}
	if format != "" || output != "" {
		if err := save(r, format, output); err != nil {
			errMsg(err.Error())
			return 1
		}
		if output != "" && output != "-" {
			okMsg("Report: " + output)
		}
	} else {
		for _, im := range r.Images {
			if len(r.Images) > 1 {
				header("Image " + im.name())
			}
			if summary {
				header("Image Summary")
				renderSummary(im)
			}
			if layers {
				header("Layers")
				renderLayers(im)
			}
			if history {
				header("Build History")
				renderHistory(im)
			}
			if scan {
				header("Risky-File Scan")
				renderRisks(im)
			}
		}
	}
	if r.incomplete() {
		return 1
	}
	return 0
}

func main() {
	var (
		fIn    = flag.String("input", "", "")
		fPcap  = flag.String("pcap", "", "")
		fSum   = flag.Bool("summary", false, "")
		fLay   = flag.Bool("layers", false, "")
		fHis   = flag.Bool("history", false, "")
		fScan  = flag.Bool("scan", false, "")
		fNoCol = flag.Bool("no-color", false, "")
		fDemo  = flag.Bool("demo", false, "")
		fSelf  = flag.Bool("selftest", false, "")
		fVer   = flag.Bool("version", false, "")
		fFmt   = flag.String("format", "", "")
		fOut   = flag.String("output", "", "")
	)
	flag.Usage = usage
	flag.Parse()
	if *fIn == "" && flag.NArg() == 1 {
		*fIn = flag.Arg(0)
	} else if flag.NArg() > 0 {
		errMsg("unexpected argument " + flag.Arg(flag.NArg()-1))
		os.Exit(2)
	}
	if *fNoCol {
		noColor = true
	}
	in := *fIn
	if in == "" {
		in = *fPcap
	}
	switch {
	case *fVer:
		fmt.Printf("%s %s  (OWL suite — %s / %s)\n", APPNAME, VERSION, AUTHOR, WEBSITE)
		return
	case *fSelf:
		os.Exit(runSelfTest())
	case *fDemo:
		demo, cleanup, err := writeDemoImage()
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		if *fFmt == "" && *fOut == "" {
			banner()
			info("synthetic docker-save image: " + demo)
		}
		code := analyzeAll(demo, true, true, true, true, *fFmt, *fOut)
		cleanup()
		os.Exit(code)
	case in != "":
		// default: all sections unless a specific one is requested
		any := *fSum || *fLay || *fHis || *fScan
		if *fFmt == "" && *fOut == "" {
			banner()
		} else {
			any = false // a saved report holds every section
		}
		if any {
			os.Exit(analyzeAll(in, *fSum, *fLay, *fHis, *fScan, "", ""))
		}
		os.Exit(analyzeAll(in, true, true, true, true, *fFmt, *fOut))
	default:
		interactive()
	}
}
