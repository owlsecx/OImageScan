package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

// ---------------------------------------------------------------------------
// Core — docker save / OCI tar parsing (stdlib only)
// ---------------------------------------------------------------------------

type manifestEntry struct {
	Config   string   `json:"Config"`
	RepoTags []string `json:"RepoTags"`
	Layers   []string `json:"Layers"`
}

type historyStep struct {
	Created    string `json:"created,omitempty"`
	CreatedBy  string `json:"created_by"`
	EmptyLayer bool   `json:"empty_layer,omitempty"`
}

type imageConfig struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Created      string `json:"created"`
	Config       struct {
		User         string              `json:"User"`
		Env          []string            `json:"Env"`
		Entrypoint   []string            `json:"Entrypoint"`
		Cmd          []string            `json:"Cmd"`
		WorkingDir   string              `json:"WorkingDir"`
		ExposedPorts map[string]struct{} `json:"ExposedPorts"`
		Labels       map[string]string   `json:"Labels"`
	} `json:"config"`
	History []historyStep `json:"history"`
}

// image is one image of the archive.
type image struct {
	manifestEntry
	cfg    imageConfig
	cfgErr string
}

// archive is what one pass over the outer tar tells.
type archive struct {
	path  string
	small map[string][]byte // JSON files
	sizes map[string]int64
	links map[string]string // docker writes a repeated layer as a link
}

func cleanName(s string) string { return strings.TrimPrefix(path.Clean("/"+s), "/") }

// openTar opens an image archive, compressed with gzip or not.
func openTar(p string) (*tar.Reader, func(), error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, nil, err
	}
	br := bufio.NewReaderSize(f, 1<<16)
	if m, _ := br.Peek(2); len(m) == 2 && m[0] == 0x1f && m[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			f.Close()
			return nil, nil, err
		}
		return tar.NewReader(gz), func() { f.Close() }, nil
	}
	return tar.NewReader(br), func() { f.Close() }, nil
}

func readArchive(p string) (*archive, error) {
	tr, done, err := openTar(p)
	if err != nil {
		return nil, err
	}
	defer done()
	a := &archive{path: p, small: map[string][]byte{}, sizes: map[string]int64{}, links: map[string]string{}}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if len(a.sizes) == 0 {
				return nil, fmt.Errorf("not a tar archive: %v", err)
			}
			return nil, fmt.Errorf("the archive is damaged or cut: %v", err)
		}
		n := cleanName(h.Name)
		switch h.Typeflag {
		case tar.TypeSymlink:
			a.links[n] = cleanName(path.Join(path.Dir(n), h.Linkname))
		case tar.TypeLink:
			a.links[n] = cleanName(h.Linkname)
		case tar.TypeReg:
			a.sizes[n] = h.Size
			if h.Size <= 8<<20 && (strings.HasSuffix(n, ".json") || strings.HasPrefix(n, "blobs/")) {
				data, err := io.ReadAll(tr)
				if err != nil {
					return nil, fmt.Errorf("the archive is damaged or cut: %v", err)
				}
				if t := bytes.TrimSpace(data); len(t) > 0 && (t[0] == '{' || t[0] == '[') {
					a.small[n] = data
				}
			}
		}
	}
	return a, nil
}

// real follows a link to the file that holds the data.
func (a *archive) real(name string) string {
	name = cleanName(name)
	for i := 0; i < 8 && a.links[name] != ""; i++ {
		name = a.links[name]
	}
	return name
}

type descriptor struct {
	Digest      string            `json:"digest"`
	Annotations map[string]string `json:"annotations"`
}

func blobName(digest string) string { return "blobs/" + strings.Replace(digest, ":", "/", 1) }

// images reads manifest.json (docker save) or index.json (OCI layout).
func (a *archive) images() ([]image, error) {
	var list []manifestEntry
	if data := a.small["manifest.json"]; data != nil {
		if err := json.Unmarshal(data, &list); err != nil {
			return nil, fmt.Errorf("manifest.json: %v", err)
		}
	} else if data := a.small["index.json"]; data != nil {
		a.ociImages(data, "", 0, &list)
	} else {
		return nil, errors.New("no manifest.json or index.json: not a docker save or OCI archive")
	}
	var out []image
	for _, m := range list {
		if len(m.Layers) == 0 && m.Config == "" {
			continue
		}
		im := image{manifestEntry: m}
		if data := a.small[a.real(m.Config)]; data == nil {
			im.cfgErr = fmt.Sprintf("config %q is not in the archive", m.Config)
		} else if err := json.Unmarshal(data, &im.cfg); err != nil {
			im.cfgErr = "config is not readable: " + err.Error()
		}
		out = append(out, im)
	}
	if len(out) == 0 {
		return nil, errors.New("the archive lists no image")
	}
	return out, nil
}

// ociImages follows an index to its manifests; attestations hold no files.
func (a *archive) ociImages(data []byte, tag string, depth int, out *[]manifestEntry) {
	var doc struct {
		Manifests []descriptor `json:"manifests"`
		Config    descriptor   `json:"config"`
		Layers    []descriptor `json:"layers"`
	}
	if depth > 4 || json.Unmarshal(data, &doc) != nil {
		return
	}
	for _, d := range doc.Manifests {
		if d.Annotations["vnd.docker.reference.type"] == "attestation-manifest" {
			continue
		}
		t := tag
		for _, k := range []string{"io.containerd.image.name", "org.opencontainers.image.ref.name"} {
			if v := d.Annotations[k]; v != "" {
				t = v
				break
			}
		}
		a.ociImages(a.small[blobName(d.Digest)], t, depth+1, out)
	}
	if doc.Config.Digest == "" {
		return
	}
	m := manifestEntry{Config: blobName(doc.Config.Digest)}
	if tag != "" {
		m.RepoTags = []string{tag}
	}
	for _, l := range doc.Layers {
		m.Layers = append(m.Layers, blobName(l.Digest))
	}
	*out = append(*out, m)
}
