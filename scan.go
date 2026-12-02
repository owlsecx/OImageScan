package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"io"
	"os"
	"strings"
)

type risk struct{ layer, why, path string }

// scanRisks walks every layer's content and flags risky files.
func scanRisks(p string, m *manifestEntry) ([]risk, int, error) {
	layerSet := map[string]bool{}
	for _, l := range m.Layers {
		layerSet[strings.TrimPrefix(l, "./")] = true
	}
	var risks []risk
	entries := 0
	f, err := os.Open(p)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			break
		}
		name := strings.TrimPrefix(h.Name, "./")
		if !layerSet[name] {
			continue
		}
		br := bufio.NewReader(tr)
		var inner io.Reader = br
		if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
			if gz, gerr := gzip.NewReader(br); gerr == nil {
				inner = gz
			}
		}
		ltr := tar.NewReader(inner)
		for {
			lh, le := ltr.Next()
			if le == io.EOF {
				break
			}
			if le != nil {
				break
			}
			entries++
			pth := lh.Name
			mode := lh.FileInfo().Mode()
			if mode&os.ModeSetuid != 0 {
				risks = append(risks, risk{shortID(name), "SETUID binary", pth})
			}
			if mode&os.ModeSetgid != 0 {
				risks = append(risks, risk{shortID(name), "SETGID binary", pth})
			}
			if mode.Perm()&0o002 != 0 && !lh.FileInfo().IsDir() {
				risks = append(risks, risk{shortID(name), "world-writable", pth})
			}
			base := pth[strings.LastIndex(pth, "/")+1:]
			switch {
			case base == ".env" || strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key"):
				risks = append(risks, risk{shortID(name), "secret/credential file", pth})
			case base == "id_rsa" || base == ".netrc" || base == ".npmrc" || base == ".dockercfg":
				risks = append(risks, risk{shortID(name), "credential file", pth})
			case strings.Contains(pth, "/.ssh/") && !lh.FileInfo().IsDir():
				risks = append(risks, risk{shortID(name), "ssh material", pth})
			case base == "bash_history" || base == ".bash_history":
				risks = append(risks, risk{shortID(name), "shell history leak", pth})
			}
		}
	}
	return risks, entries, nil
}
