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

// Library is every built-in pack and profile, by name. The packs are templates: a tenant
// uses its own copy, made from Sources. The profiles are used as they are.
type Library struct {
	Packs          map[string]*policy.Document
	Sources        map[string][]byte
	Profiles       map[string]*policy.Profile
	ProfileSources map[string][]byte
}

// Load parses the embedded files.
func Load() (Library, error) {
	packs, err := parseAll("*.yaml", policy.ParsePack, func(d *policy.Document) string { return d.Name })
	if err != nil {
		return Library{}, err
	}
	profiles, err := parseAll("profiles/*.yaml", policy.ParseProfile, func(p *policy.Profile) string { return p.Name })
	if err != nil {
		return Library{}, err
	}
	sources := map[string][]byte{}
	for name := range packs {
		if sources[name], err = files.ReadFile(name + ".yaml"); err != nil {
			return Library{}, err
		}
	}
	profileSources := map[string][]byte{}
	for name := range profiles {
		if profileSources[name], err = files.ReadFile("profiles/" + name + ".yaml"); err != nil {
			return Library{}, err
		}
	}
	return Library{packs, sources, profiles, profileSources}, nil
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
