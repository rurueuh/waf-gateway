package main

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/corazawaf/libinjection-go"
)

type condition struct {
	Field      string `json:"field"`
	Name       string `json:"name"`
	Op         string `json:"op"`
	Value      string `json:"value"`
	IgnoreCase bool   `json:"ignoreCase"`
	Negate     bool   `json:"negate"`
}

type customRule struct {
	ID          int         `json:"id"`
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Enabled     bool        `json:"enabled"`
	Action      string      `json:"action"`
	Score       int         `json:"score"`
	Severity    string      `json:"severity"`
	Match       string      `json:"match"`
	Conditions  []condition `json:"conditions"`
}

type test func(*request) bool

type compiledRule struct {
	customRule
	tests   []test
	problem string
}

var fields = map[string]func(*request) string{
	"path":         (*request).path,
	"uri":          func(r *request) string { return r.uri },
	"query":        (*request).query,
	"method":       func(r *request) string { return r.method },
	"host":         func(r *request) string { return r.host },
	"user_agent":   func(r *request) string { return r.header.Get("User-Agent") },
	"content_type": func(r *request) string { return r.header.Get("Content-Type") },
	"client_ip":    func(r *request) string { return r.client },
	"body":         func(r *request) string { return string(r.body) },
}

var climbs = regexp.MustCompile(`(?:^|[/\\=])\.\.(?:[/\\]|$)`)

func compileRules(rules []customRule) []compiledRule {
	out := []compiledRule{}
	for _, r := range rules {
		if r.Enabled {
			out = append(out, compileRule(r))
		}
	}
	return out
}

func compileRule(r customRule) compiledRule {
	c := compiledRule{customRule: r}
	if len(r.Conditions) == 0 {
		c.problem = "it has no condition"
		return c
	}
	if !slices.Contains([]string{"block", "log", "score"}, r.Action) {
		c.problem = fmt.Sprintf("unknown action %q", r.Action)
		return c
	}
	for i, x := range r.Conditions {
		t, err := x.compile()
		if err != nil {
			c.tests, c.problem = nil, fmt.Sprintf("condition %d: %s", i+1, err)
			return c
		}
		c.tests = append(c.tests, t)
	}
	return c
}

func (r compiledRule) matches(req *request) bool {
	if r.problem != "" {
		return false
	}
	for _, t := range r.tests {
		if t(req) == (r.Match == "any") {
			return r.Match == "any"
		}
	}
	return r.Match != "any"
}

func (r compiledRule) points() int {
	switch {
	case r.Action == "log":
		return 0
	case r.Action == "block":
		return max(r.Score, blockScore)
	case r.Score <= 0:
		return 5
	}
	return r.Score
}

func (r compiledRule) info() ruleInfo {
	msg := r.Description
	if msg == "" {
		msg = r.Name
	}
	return ruleInfo{ID: r.ID, Name: r.Name, Phase: "body", Severity: r.Severity, Action: r.Action, Score: r.points(), Msg: msg, Tags: []string{"custom"}}
}

func (c condition) values() (func(*request) []string, error) {
	switch c.Field {
	case "header", "param", "cookie":
		if c.Name == "" {
			return nil, fmt.Errorf("the name of the %s is missing", c.Field)
		}
	}
	switch c.Field {
	case "header":
		return func(r *request) []string { return r.header.Values(c.Name) }, nil
	case "param":
		return func(r *request) []string { return r.params(c.Name) }, nil
	case "cookie":
		return func(r *request) []string { return r.cookies(c.Name) }, nil
	}
	read, known := fields[c.Field]
	if !known {
		return nil, fmt.Errorf("unknown field %q", c.Field)
	}
	return func(r *request) []string { return []string{read(r)} }, nil
}

func (c condition) compile() (test, error) {
	values, err := c.values()
	if err != nil {
		return nil, err
	}
	check, err := c.check()
	if err != nil {
		return nil, err
	}
	if c.detects() {
		values = c.decoded(values)
	}
	negate := c.Negate != (c.Op == "not_equals")
	return func(r *request) bool {
		list := values(r)
		if len(list) == 0 {
			list = []string{""}
		}
		return slices.ContainsFunc(list, check) != negate
	}, nil
}

func (c condition) detects() bool {
	return c.Op == "sqli" || c.Op == "xss" || c.Op == "traversal"
}

func (c condition) decoded(values func(*request) []string) func(*request) []string {
	return func(r *request) []string {
		if c.Field == "query" || c.Field == "body" {
			return r.arguments(c.Field)
		}
		out := []string{}
		for _, v := range values(r) {
			for range 2 {
				if plain, err := url.PathUnescape(v); err == nil {
					v = plain
				}
			}
			out = append(out, v)
		}
		return out
	}
}

func (c condition) check() (func(string) bool, error) {
	switch c.Op {
	case "sqli":
		return func(s string) bool { found, _ := libinjection.IsSQLi(s); return found }, nil
	case "xss":
		return libinjection.IsXSS, nil
	case "traversal":
		return climbs.MatchString, nil
	case "ssrf", "ldap", "nosql":
		return nil, fmt.Errorf("the %q detector does not exist in Coraza", c.Op)
	case "len_gt", "len_lt":
		n, err := strconv.Atoi(strings.TrimSpace(c.Value))
		if err != nil || n < 0 {
			return nil, fmt.Errorf("the length must be a positive number")
		}
		if c.Op == "len_gt" {
			return func(s string) bool { return len(s) > n }, nil
		}
		return func(s string) bool { return len(s) < n }, nil
	}
	if strings.TrimSpace(c.Value) == "" {
		return nil, fmt.Errorf("a value is required")
	}
	want, fold := c.Value, func(s string) string { return s }
	if c.IgnoreCase {
		fold = strings.ToLower
		if c.Op != "matches" {
			want = fold(want)
		}
	}
	switch c.Op {
	case "equals", "not_equals":
		return func(s string) bool { return fold(s) == want }, nil
	case "contains":
		return func(s string) bool { return strings.Contains(fold(s), want) }, nil
	case "starts_with":
		return func(s string) bool { return strings.HasPrefix(fold(s), want) }, nil
	case "ends_with":
		return func(s string) bool { return strings.HasSuffix(fold(s), want) }, nil
	case "matches":
		re, err := regexp.Compile(want)
		if err != nil {
			return nil, err
		}
		return func(s string) bool { return re.MatchString(fold(s)) }, nil
	case "in":
		items := []string{}
		for _, item := range strings.FieldsFunc(want, func(r rune) bool { return r == '\n' || r == ',' }) {
			if item = strings.TrimSpace(item); item != "" {
				items = append(items, item)
			}
		}
		if len(items) == 0 {
			return nil, fmt.Errorf("the list is empty")
		}
		return func(s string) bool {
			s = fold(s)
			return slices.ContainsFunc(items, func(item string) bool { return strings.Contains(s, item) })
		}, nil
	}
	return nil, fmt.Errorf("unknown operator %q", c.Op)
}
