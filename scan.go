package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

type risk struct {
	Layer    string `json:"layer"`
	Severity string `json:"severity"`
	Why      string `json:"why"`
	Path     string `json:"path"`
}

// layerResult is the content scan of one layer; Err tells why it is not complete.
type layerResult struct {
	Entries int    `json:"entries"`
	Risks   []risk `json:"risks"`
	Err     string `json:"error,omitempty"`
}

// normalSetuid: programs that need the bit on every Linux.
var normalSetuid = map[string]bool{"su": true, "sudo": true, "passwd": true, "chsh": true, "chfn": true, "gpasswd": true,
	"newgrp": true, "mount": true, "umount": true, "chage": true, "expiry": true, "unix_chkpwd": true, "pam_extrausers_chkpwd": true,
	"ssh-agent": true, "wall": true, "write": true, "fusermount": true, "fusermount3": true, "crontab": true, "pkexec": true}

func fileRisks(layer string, h *tar.Header, content io.Reader) []risk {
	var out []risk
	mode, name := h.FileInfo().Mode(), "/"+cleanName(h.Name)
	base := path.Base(name)
	add := func(sev, why string) { out = append(out, risk{layer, sev, why, name}) }
	if !mode.IsRegular() || h.Typeflag == tar.TypeLink { // links and folders carry no rights or data of their own
		return nil
	}
	for _, b := range []struct {
		on  bool
		why string
	}{{mode&os.ModeSetuid != 0, "SETUID binary"}, {mode&os.ModeSetgid != 0, "SETGID binary"}} {
		if b.on && normalSetuid[base] {
			add("info", b.why+" (normal on Linux)")
		} else if b.on {
			add("medium", b.why)
		}
	}
	if mode.Perm()&0o002 != 0 {
		add("medium", "world-writable")
	}
	private := func() bool { // a certificate is public, only a private key is a secret
		head, _ := io.ReadAll(io.LimitReader(content, 1<<20))
		return bytes.Contains(head, []byte("PRIVATE KEY"))
	}
	switch low := strings.ToLower(base); {
	case low == ".env" || strings.HasPrefix(low, ".env.") && !strings.HasSuffix(low, "example") && !strings.HasSuffix(low, "sample"):
		add("high", "secret/credential file")
	case strings.HasSuffix(low, ".pem") || strings.HasSuffix(low, ".key"):
		if private() {
			add("high", "private key")
		}
	case low == "id_rsa" || low == "id_dsa" || low == "id_ecdsa" || low == "id_ed25519":
		add("high", "private key")
	case low == ".netrc" || low == ".npmrc" || low == ".dockercfg" || low == ".git-credentials" || low == ".pypirc" ||
		strings.HasSuffix(name, "/.docker/config.json") || strings.HasSuffix(name, "/.aws/credentials"):
		add("high", "credential file")
	case strings.Contains(name, "/.ssh/"):
		add("medium", "ssh material")
	case low == "bash_history" || strings.HasSuffix(low, "_history"):
		add("medium", "shell history leak")
	}
	return out
}

// scanLayers walks the content of every layer of the wanted images in one pass.
func (a *archive) scanLayers(ims []image) (map[string]*layerResult, error) {
	res := map[string]*layerResult{}
	for _, im := range ims {
		for _, l := range im.Layers {
			n := a.real(l)
			if res[n] == nil {
				res[n] = &layerResult{Err: "not in the archive", Risks: []risk{}}
			}
		}
	}
	tr, done, err := openTar(a.path)
	if err != nil {
		return nil, err
	}
	defer done()
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if lr := res[cleanName(h.Name)]; lr != nil && h.Typeflag == tar.TypeReg {
			lr.Err = ""
			if err := scanLayer(shortID(cleanName(h.Name)), tr, lr); err != nil {
				lr.Err = err.Error()
			}
		}
	}
	return res, nil
}

func scanLayer(id string, in io.Reader, lr *layerResult) error {
	br := bufio.NewReader(in)
	var inner io.Reader = br
	magic, _ := br.Peek(4)
	switch {
	case bytes.HasPrefix(magic, []byte{0x1f, 0x8b}):
		gz, err := gzip.NewReader(br)
		if err != nil {
			return err
		}
		inner = gz
	case bytes.Equal(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return errors.New("compressed with zstd, which this tool cannot read; export the image with gzip or uncompressed layers")
	}
	tr := tar.NewReader(inner)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("damaged after %d entries: %v", lr.Entries, err)
		}
		lr.Entries++
		lr.Risks = append(lr.Risks, fileRisks(id, h, tr)...)
	}
}
