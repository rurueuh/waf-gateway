package main

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
)

const (
	maxHosts     = 128
	maxHostBytes = 253
)

type requestKey struct{ project, host, mode, decision string }

type hitKey struct {
	project, host string
	rule          int
	name          string
}

type metrics struct {
	mu       sync.Mutex
	hosts    map[string]map[string]bool
	requests map[requestKey]int
	hits     map[hitKey]int
}

func newMetrics() *metrics {
	return &metrics{hosts: map[string]map[string]bool{}, requests: map[requestKey]int{}, hits: map[hitKey]int{}}
}

func (m *metrics) label(project, host string) string {
	host, _, _ = strings.Cut(strings.ToLower(host), ":")
	seen := m.hosts[project]
	if seen == nil {
		seen = map[string]bool{}
		m.hosts[project] = seen
	}
	if seen[host] {
		return host
	}
	plain := func(r rune) bool { return r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' }
	if host == "" || len(host) > maxHostBytes || len(seen) >= maxHosts || strings.ContainsFunc(host, func(r rune) bool { return !plain(r) }) {
		return "other"
	}
	seen[host] = true
	return host
}

func (m *metrics) record(project, host, mode, decision string, hits []hit) {
	m.mu.Lock()
	defer m.mu.Unlock()
	host = m.label(project, host)
	m.requests[requestKey{project, host, mode, decision}]++
	for _, h := range hits {
		m.hits[hitKey{project, host, h.ID, h.Name}]++
	}
}

func (m *metrics) render(tenants map[string]*tenant) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out strings.Builder
	head := func(name, kind, help string) {
		fmt.Fprintf(&out, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
	}
	head("waf_requests_total", "counter", "Requests evaluated by the WAF.")
	for _, k := range slices.SortedFunc(maps.Keys(m.requests), func(a, b requestKey) int {
		return cmp.Or(cmp.Compare(a.project, b.project), cmp.Compare(a.host, b.host), cmp.Compare(a.mode, b.mode), cmp.Compare(a.decision, b.decision))
	}) {
		fmt.Fprintf(&out, "waf_requests_total{project=%q,host=%q,mode=%q,decision=%q} %d\n", k.project, k.host, k.mode, k.decision, m.requests[k])
	}
	head("waf_rule_hits_total", "counter", "Rule hits recorded by the WAF.")
	for _, k := range slices.SortedFunc(maps.Keys(m.hits), func(a, b hitKey) int {
		return cmp.Or(cmp.Compare(a.project, b.project), cmp.Compare(a.host, b.host), cmp.Compare(a.rule, b.rule))
	}) {
		fmt.Fprintf(&out, "waf_rule_hits_total{project=%q,host=%q,rule=\"%d\",name=%q} %d\n", k.project, k.host, k.rule, k.name, m.hits[k])
	}
	head("waf_tenant_config_ok", "gauge", "1 when the configuration of the project is in use, 0 when it was rejected.")
	for _, name := range slices.Sorted(maps.Keys(tenants)) {
		ok := 0
		if tenants[name].healthy {
			ok = 1
		}
		fmt.Fprintf(&out, "waf_tenant_config_ok{project=%q} %d\n", name, ok)
	}
	return out.String()
}
