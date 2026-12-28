// Package packs holds the built-in Starter Packs and Connector Profiles.
package packs

import (
	"embed"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/authreins/ztg/internal/policy"
)

//go:embed *.yaml profiles/*.yaml
var files embed.FS

// Library is every built-in pack and profile, by name.
type Library struct {
	Packs    map[string]*policy.Document
	Profiles map[string]*policy.Profile
}

// Load parses the embedded files.
func Load() (Library, error) {
	packs, err := parseAll("*.yaml", policy.ParsePack, func(d *policy.Document) string { return d.Name })
	if err != nil {
		return Library{}, err
	}
	profiles, err := parseAll("profiles/*.yaml", policy.ParseProfile, func(p *policy.Profile) string { return p.Name })
	return Library{packs, profiles}, err
}

func parseAll[T any](glob string, parse func([]byte) (*T, error), name func(*T) string) (map[string]*T, error) {
	paths, err := fs.Glob(files, glob)
	if err != nil {
		return nil, err
	}
	all := map[string]*T{}
	for _, p := range paths {
		data, err := files.ReadFile(p)
		if err != nil {
			return nil, err
		}
		v, err := parse(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if name(v) != strings.TrimSuffix(path.Base(p), ".yaml") {
			return nil, fmt.Errorf("%s: the name inside is %q", p, name(v))
		}
		all[name(v)] = v
	}
	return all, nil
}
