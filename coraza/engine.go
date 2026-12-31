package main

import (
	_ "embed"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
)

const (
	rulesDir   = "@owasp_crs"
	crsPoints  = 5
	blockScore = 100
)

//go:embed base.conf
var baseConf string

type ruleInfo struct {
	ID       int      `json:"id"`
	Name     string   `json:"name"`
	Phase    string   `json:"phase"`
	Severity string   `json:"severity"`
	Action   string   `json:"action"`
	Score    int      `json:"score"`
	Msg      string   `json:"msg"`
	Tags     []string `json:"tags"`
	level    int
}

type engine struct {
	waf     coraza.WAF
	rules   []ruleInfo
	names   map[int]ruleInfo
	version string
	files   []string
}

func newEngine() (*engine, error) {
	names, err := fs.Glob(crs.FS, rulesDir+"/REQUEST-*.conf")
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	e := &engine{names: map[int]ruleInfo{}, files: names}
	texts := []string{baseConf}
	for _, name := range names {
		text, err := fs.ReadFile(crs.FS, name)
		if err != nil {
			return nil, err
		}
		if m := crsVersion.FindSubmatch(text); m != nil && e.version == "" {
			e.version = string(m[1])
		}
		texts = append(texts, string(text))
	}
	for i, text := range texts {
		group := "protocol"
		if i > 0 {
			group = strings.ToLower(strings.TrimSuffix(path.Base(names[i-1]), ".conf"))
		}
		for _, r := range describe(text, group) {
			e.rules = append(e.rules, r)
			e.names[r.ID] = r
		}
	}
	e.waf, err = e.build()
	return e, err
}

func (e *engine) build() (coraza.WAF, error) {
	config := coraza.NewWAFConfig().WithRootFS(crs.FS).WithDirectives(baseConf)
	for _, name := range e.files {
		config = config.WithDirectives("Include " + name)
	}
	return coraza.NewWAF(config)
}

type exception struct {
	rule int
	path string
}

var plainPath = regexp.MustCompile(`^/[!-~]*$`)

func parseException(text string) (exception, error) {
	id, where, ok := strings.Cut(text, "=")
	rule, err := strconv.Atoi(strings.TrimSpace(id))
	if !ok || err != nil || rule <= 0 {
		return exception{}, fmt.Errorf("exception %q must be RULE_ID=/path", text)
	}
	if where == "/" || len(where) > 256 || !plainPath.MatchString(where) || strings.ContainsAny(where, `?#%\;`) || strings.Contains(where, "//") || strings.Contains(where, "/.") {
		return exception{}, fmt.Errorf("exception %q does not have a plain path", text)
	}
	return exception{rule, where}, nil
}

func (x exception) covers(path string) bool {
	if !plainPath.MatchString(path) || strings.ContainsAny(path, `%\;`) || strings.Contains(path, "//") || strings.Contains(path, "/.") {
		return false
	}
	return path == x.path || strings.HasPrefix(path, strings.TrimSuffix(x.path, "/")+"/")
}

var (
	crsVersion  = regexp.MustCompile(`OWASP CRS ver\.([0-9.]+)`)
	joinedLines = regexp.MustCompile(`\\\r?\n\s*`)
	ruleID      = regexp.MustCompile(`\bid:'?(\d+)`)
	rulePhase   = regexp.MustCompile(`\bphase:'?(\d)`)
	ruleMsg     = regexp.MustCompile(`\bmsg:'((?:[^'\\]|\\.)*)'`)
	rulePoints  = regexp.MustCompile(`inbound_anomaly_score_pl1=\+%\{tx\.([a-z]+)_anomaly_score\}`)
	ruleChain   = regexp.MustCompile(`[,"]\s*chain\s*[,"]`)
	ruleLevel   = regexp.MustCompile(`\bseverity:'?([A-Za-z]+)`)
	ruleTag     = regexp.MustCompile(`\btag:'((?:[^'\\]|\\.)*)'`)
	notWord     = regexp.MustCompile(`[^a-z0-9]+`)
)

var levels = map[string]struct {
	severity string
	points   int
}{
	"CRITICAL": {"critical", 5},
	"ERROR":    {"high", 4},
	"WARNING":  {"medium", 3},
	"NOTICE":   {"low", 2},
}

func describe(text, group string) []ruleInfo {
	out := []ruleInfo{}
	kept, level, chained := false, 0, false
	for _, line := range strings.Split(joinedLines.ReplaceAllString(text, ""), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "SecRule") {
			continue
		}
		if !chained {
			level, kept = 0, false
			if r, ok := describeRule(line, group); ok {
				out, kept = append(out, r), true
			}
		} else {
			level++
		}
		if p := rulePoints.FindStringSubmatch(line); p != nil && kept {
			r := &out[len(out)-1]
			r.Score, r.level = levels[strings.ToUpper(p[1])].points*blockScore/crsPoints, level
		}
		chained = ruleChain.MatchString(line)
	}
	return out
}

func describeRule(line, group string) (ruleInfo, bool) {
	id, msg := ruleID.FindStringSubmatch(line), ruleMsg.FindStringSubmatch(line)
	severity := ruleLevel.FindStringSubmatch(line)
	if id == nil || msg == nil || severity == nil || strings.HasPrefix(id[1], "949") {
		return ruleInfo{}, false
	}
	r := ruleInfo{Msg: msg[1], Phase: "body", Action: "score", Tags: []string{}}
	r.ID, _ = strconv.Atoi(id[1])
	r.Name = strings.Trim(notWord.ReplaceAllString(strings.ToLower(msg[1]), "-"), "-")
	r.Severity = levels[strings.ToUpper(severity[1])].severity
	if p := rulePhase.FindStringSubmatch(line); p != nil && p[1] == "1" {
		r.Phase = "headers"
	}
	basic := group == "protocol"
	if basic {
		r.Action, r.Score = "block", blockScore
	}
	for _, t := range ruleTag.FindAllStringSubmatch(line, -1) {
		switch {
		case t[1] == "paranoia-level/1":
			basic = true
		case strings.HasPrefix(t[1], "attack-"):
			r.Tags = append(r.Tags, strings.TrimPrefix(t[1], "attack-"))
		}
	}
	return r, basic
}
