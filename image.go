package main

import (
	"archive/tar"
	"encoding/json"
	"fmt"
	"io"
	"os"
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
	History []struct {
		Created    string `json:"created"`
		CreatedBy  string `json:"created_by"`
		EmptyLayer bool   `json:"empty_layer"`
	} `json:"history"`
}

func readEntry(archivePath, name string) ([]byte, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if strings.TrimPrefix(h.Name, "./") == strings.TrimPrefix(name, "./") {
			return io.ReadAll(tr)
		}
	}
	return nil, fmt.Errorf("entry %q not found", name)
}

func loadManifest(p string) (*manifestEntry, error) {
	data, err := readEntry(p, "manifest.json")
	if err != nil {
		return nil, err
	}
	var m []manifestEntry
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	if len(m) == 0 {
		return nil, fmt.Errorf("empty manifest")
	}
	return &m[0], nil
}

func loadConfig(p string, m *manifestEntry) imageConfig {
	var cfg imageConfig
	if data, err := readEntry(p, m.Config); err == nil {
		json.Unmarshal(data, &cfg)
	}
	return cfg
}

func layerSizes(p string) map[string]int64 {
	sizes := map[string]int64{}
	f, err := os.Open(p)
	if err != nil {
		return sizes
	}
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		h, e := tr.Next()
		if e != nil {
			break
		}
		sizes[strings.TrimPrefix(h.Name, "./")] = h.Size
	}
	return sizes
}
