// SPDX-License-Identifier: MIT
// Copyright (c) 2027 eshu-hq

package registry

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	entriesDir    = "entries"
	tombstonesDir = "tombstones"
	yamlExt       = ".yaml"
	// PublisherScopeDir is the tombstone shard directory for publisher-scope
	// records, which name no component.
	PublisherScopeDir = "_publisher"
)

// Load reads every entry and tombstone file under root. Decode and path-shape
// failures are collected in Registry.LoadIssues rather than aborting, so one
// review pass reports every problem.
func Load(root fs.FS) (*Registry, error) {
	reg := &Registry{}
	if err := loadTree(root, entriesDir, reg.loadEntry); err != nil {
		return nil, err
	}
	if err := loadTree(root, tombstonesDir, reg.loadTombstone); err != nil {
		return nil, err
	}
	sortIssues(reg.LoadIssues)
	return reg, nil
}

func loadTree(root fs.FS, dir string, load func(root fs.FS, p string)) error {
	if _, err := fs.Stat(root, dir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat %s: %w", dir, err)
	}
	var files []string
	err := fs.WalkDir(root, dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && path.Base(p) != ".gitkeep" {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("walk %s: %w", dir, err)
	}
	sort.Strings(files)
	for _, p := range files {
		load(root, p)
	}
	return nil
}

func (r *Registry) addLoadIssue(code, p, field, message string) {
	r.LoadIssues = append(r.LoadIssues, Issue{Code: code, Path: p, Field: field, Message: message})
}

// shardParts splits <dir>/<publisher>/<id>/<name>.yaml into its parts.
func shardParts(p string) (publisher, id, name string, ok bool) {
	parts := strings.Split(p, "/")
	if len(parts) != 4 || !strings.HasSuffix(parts[3], yamlExt) {
		return "", "", "", false
	}
	name = strings.TrimSuffix(parts[3], yamlExt)
	if parts[1] == "" || parts[2] == "" || name == "" {
		return "", "", "", false
	}
	return parts[1], parts[2], name, true
}

func (r *Registry) loadEntry(root fs.FS, p string) {
	publisher, id, version, ok := shardParts(p)
	if !ok {
		r.addLoadIssue("invalid_path", p, "", "entry files must be entries/<publisher>/<id>/<version>.yaml")
		return
	}
	data, err := fs.ReadFile(root, p)
	if err != nil {
		r.addLoadIssue("unreadable_file", p, "", "entry file could not be read")
		return
	}
	file := EntryFile{Path: p, PathPublisher: publisher, PathComponentID: id, PathVersion: version}
	if err := decodeStrict(data, &file.Submission); err != nil {
		r.addLoadIssue("invalid_entry_file", p, "", err.Error())
		return
	}
	var authored struct {
		Installable *bool       `yaml:"installable"`
		Revocation  *Revocation `yaml:"revocation"`
	}
	if err := yaml.Unmarshal(data, &authored); err != nil {
		r.addLoadIssue("invalid_entry_file", p, "", err.Error())
		return
	}
	file.AuthoredInstallable = authored.Installable
	file.AuthoredRevocation = authored.Revocation
	r.Entries = append(r.Entries, file)
}

func (r *Registry) loadTombstone(root fs.FS, p string) {
	publisher, id, _, ok := shardParts(p)
	if !ok {
		r.addLoadIssue("invalid_path", p, "", "tombstone files must be tombstones/<publisher>/<id>/<tombstone>.yaml")
		return
	}
	data, err := fs.ReadFile(root, p)
	if err != nil {
		r.addLoadIssue("unreadable_file", p, "", "tombstone file could not be read")
		return
	}
	file := TombstoneFile{Path: p, PathPublisher: publisher, PathComponentID: id}
	if err := decodeStrict(data, &file.Tombstone); err != nil {
		r.addLoadIssue("invalid_tombstone_file", p, "", err.Error())
		return
	}
	r.Tombstones = append(r.Tombstones, file)
}

// decodeStrict decodes exactly one YAML document and rejects unknown fields.
func decodeStrict(data []byte, out any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("file must contain exactly one YAML document")
	}
	return nil
}

func sortIssues(issues []Issue) {
	sort.SliceStable(issues, func(i, j int) bool {
		a, b := issues[i], issues[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Code != b.Code {
			return a.Code < b.Code
		}
		if a.Field != b.Field {
			return a.Field < b.Field
		}
		return a.Message < b.Message
	})
}
