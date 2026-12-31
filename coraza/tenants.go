package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
)

const (
	maxConfigBytes = 2 << 20
	maxTenantBody  = 16 << 20
	defaultBody    = 1 << 20
)

type tenantConfig struct {
	Managed       []customRule `json:"managed"`
	Disabled      []int        `json:"disabled"`
	Exceptions    []string     `json:"exceptions"`
	MaxBody       int          `json:"maxBody"`
	BinaryUploads bool         `json:"binaryUploads"`
}

type tenant struct {
	raw           []byte
	custom        []compiledRule
	disabled      map[int]bool
	exceptions    []exception
	maxBody       int
	binaryUploads bool
	healthy       bool
}

type tenants struct {
	engine *engine
	dir    string
	file   string
	loaded atomic.Pointer[map[string]*tenant]
}

var tenantName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func newTenants(e *engine, dir, file string) *tenants {
	t := &tenants{engine: e, dir: dir, file: file}
	t.loaded.Store(&map[string]*tenant{})
	return t
}

func (t *tenants) count() int { return len(*t.loaded.Load()) }

func (t *tenants) of(name string) *tenant { return (*t.loaded.Load())[name] }

func (t *tenants) nameOf(file string) string {
	rest, ok := strings.CutPrefix(file, "namespace_")
	name, rest, cut := strings.Cut(rest, ".configmap_")
	if !ok || !cut || !tenantName.MatchString(name) || rest != strings.ReplaceAll(t.file, "{tenant}", name)+".coraza.json" {
		return ""
	}
	return name
}

func (t *tenants) reload() {
	entries, err := os.ReadDir(t.dir)
	if err != nil {
		slog.Warn("project folder unreadable, settings kept", "error", err.Error())
		return
	}
	current := *t.loaded.Load()
	next := make(map[string]*tenant, len(entries))
	changed := 0
	for _, entry := range entries {
		name := t.nameOf(entry.Name())
		if name == "" {
			continue
		}
		previous := current[name]
		raw, err := readConfig(filepath.Join(t.dir, entry.Name()))
		if err != nil {
			slog.Warn("project settings unreadable", "project", name, "error", err.Error())
			if previous != nil {
				next[name] = previous
			}
			continue
		}
		if previous != nil && bytes.Equal(previous.raw, raw) {
			next[name] = previous
			continue
		}
		next[name] = load(name, raw, previous)
		changed++
	}
	if changed == 0 && len(next) == len(current) {
		return
	}
	t.loaded.Store(&next)
	slog.Info("project settings loaded", "projects", len(next), "changed", changed)
}

func readConfig(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxConfigBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxConfigBytes)
	}
	return os.ReadFile(path)
}

func load(name string, raw []byte, previous *tenant) *tenant {
	var config tenantConfig
	err := json.Unmarshal(raw, &config)
	var next *tenant
	if err == nil {
		next, err = compileTenant(config)
	}
	if err == nil {
		for _, r := range next.custom {
			if r.problem != "" {
				slog.Warn("custom rule left out", "project", name, "rule", r.ID, "error", r.problem)
			}
		}
		next.raw, next.healthy = raw, true
		return next
	}
	kept := &tenant{maxBody: defaultBody}
	if previous != nil {
		*kept = *previous
	}
	slog.Error("invalid settings, last good ones kept", "project", name, "error", err.Error())
	kept.raw, kept.healthy = raw, false
	return kept
}

func compileTenant(c tenantConfig) (*tenant, error) {
	t := &tenant{custom: compileRules(c.Managed), disabled: map[int]bool{}, maxBody: defaultBody, binaryUploads: c.BinaryUploads}
	for _, id := range c.Disabled {
		t.disabled[id] = true
	}
	for _, text := range c.Exceptions {
		x, err := parseException(text)
		if err != nil {
			return nil, err
		}
		t.exceptions = append(t.exceptions, x)
	}
	if c.MaxBody > 0 {
		t.maxBody = min(c.MaxBody, maxTenantBody)
	}
	return t, nil
}

func (t *tenant) skips(rule int, r *request) bool {
	if t.disabled[rule] {
		return true
	}
	for _, x := range t.exceptions {
		if x.rule == rule && !r.rerouted() && x.covers(r.path()) {
			return true
		}
	}
	return false
}
