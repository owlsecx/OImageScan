package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)

// ---------------------------------------------------------------------------
// Synthetic docker-save image builder (demo + self-test)
// ---------------------------------------------------------------------------

// buildDemoImage assembles a valid docker-save tarball in memory containing a
// config with history and one gzipped layer holding several risky files.
func buildDemoImage() []byte {
	// Inner layer tar (then gzipped).
	var layerBuf bytes.Buffer
	ltw := tar.NewWriter(&layerBuf)
	add := func(name string, mode int64, body string) {
		ltw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(body)), Typeflag: tar.TypeReg})
		ltw.Write([]byte(body))
	}
	add("app/main", 0o755, "ELF-ish binary")
	add("usr/bin/ping", 0o4755, "setuid binary") // setuid
	add("app/.env", 0o644, "API_KEY=supersecret\n")
	add("root/.ssh/id_rsa", 0o600, "-----BEGIN OPENSSH PRIVATE KEY-----\n")
	add("tmp/scratch", 0o666, "world writable") // world-writable
	add("root/.bash_history", 0o600, "curl http://x | sh\n")
	ltw.Close()
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	gw.Write(layerBuf.Bytes())
	gw.Close()

	cfg := map[string]any{
		"architecture": "amd64",
		"os":           "linux",
		"created":      "2026-01-01T00:00:00Z",
		"config": map[string]any{
			"User":       "",
			"Cmd":        []string{"/bin/sh"},
			"WorkingDir": "/app",
		},
		"history": []map[string]any{
			{"created_by": "/bin/sh -c #(nop) ADD file:... in /"},
			{"created_by": "/bin/sh -c #(nop) ENV API_KEY=supersecret"},
			{"created_by": "/bin/sh -c apt-get update && apt-get install -y curl"},
		},
	}
	cfgJSON, _ := json.Marshal(cfg)
	sum := sha256.Sum256(cfgJSON)
	cfgName := hex.EncodeToString(sum[:]) + ".json"

	manifest := []map[string]any{{
		"Config":   cfgName,
		"RepoTags": []string{"demo/owl:latest"},
		"Layers":   []string{"layer0.tar"},
	}}
	manJSON, _ := json.Marshal(manifest)

	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	writeFile := func(name string, body []byte) {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write(body)
	}
	writeFile(cfgName, cfgJSON)
	writeFile("layer0.tar", gz.Bytes())
	writeFile("manifest.json", manJSON)
	tw.Close()
	return out.Bytes()
}

func writeDemoImage() (string, func(), error) {
	f, err := os.CreateTemp("", "oimagescan-demo-*.tar")
	if err != nil {
		return "", func() {}, err
	}
	f.Write(buildDemoImage())
	f.Close()
	return f.Name(), func() { os.Remove(f.Name()) }, nil
}

// ---------------------------------------------------------------------------
// Self-test
// ---------------------------------------------------------------------------

func runSelfTest() int {
	banner()
	header("Self-Test")
	pass, fail := 0, 0
	ck := func(name string, cond bool, detail string) {
		if cond {
			pass++
			fmt.Println("  " + col("[✔] ", GRN) + col(name, W))
		} else {
			fail++
			fmt.Println("  " + col("[✘] ", R) + col(name, W) + col("  "+detail, GY))
		}
	}
	path, cleanup, err := writeDemoImage()
	if err != nil {
		errMsg(err.Error())
		return 1
	}
	defer cleanup()

	m, err := loadManifest(path)
	ck("manifest.json parses", err == nil && m != nil, fmt.Sprint(err))
	if m == nil {
		errMsg("cannot continue without manifest")
		return 1
	}
	ck("one layer referenced", len(m.Layers) == 1, fmt.Sprint(m.Layers))
	ck("repo tag present", len(m.RepoTags) == 1 && m.RepoTags[0] == "demo/owl:latest", fmt.Sprint(m.RepoTags))

	cfg := loadConfig(path, m)
	ck("config: architecture amd64", cfg.Architecture == "amd64", cfg.Architecture)
	ck("config: runs as root (empty User)", cfg.Config.User == "", cfg.Config.User)
	ck("config: history has 3 steps", len(cfg.History) == 3, fmt.Sprint(len(cfg.History)))

	sizes := layerSizes(path)
	ck("layer size resolved", sizes["layer0.tar"] > 0, fmt.Sprint(sizes))

	risks, entries, err := scanRisks(path, m)
	ck("scan walked gzipped layer entries", err == nil && entries >= 6, fmt.Sprint(entries, err))
	has := func(why string) bool {
		for _, r := range risks {
			if r.why == why {
				return true
			}
		}
		return false
	}
	ck("detects SETUID binary", has("SETUID binary"), "")
	ck("detects world-writable file", has("world-writable"), "")
	ck("detects secret/credential file (.env)", has("secret/credential file"), "")
	ck("detects credential file (id_rsa)", has("credential file") || has("ssh material"), "")
	ck("detects shell history leak", has("shell history leak"), "")

	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("all %d self-tests passed", pass))
		return 0
	}
	errMsg(fmt.Sprintf("%d passed, %d FAILED", pass, fail))
	return 1
}
