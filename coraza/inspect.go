package main

import (
	"mime"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

const (
	firstProtocolRule, lastProtocolRule = 200000, 200999
	unreadableBody, ambiguousForm       = 200002, 200003
)

type hit struct {
	ID       int    `json:"id"`
	Name     string `json:"name"`
	Action   string `json:"action"`
	Severity string `json:"severity"`
	Score    int    `json:"score"`
	Msg      string `json:"msg"`
}

type verdict struct {
	hits  []hit
	score int
}

func (v *verdict) blocks() bool { return v.score >= blockScore }

func (v *verdict) add(r ruleInfo, points int) {
	v.score += points
	v.hits = append(v.hits, hit{r.ID, r.Name, r.Action, r.Severity, points, r.Msg})
}

func (v *verdict) ids() string {
	out := make([]string, len(v.hits))
	for i, h := range v.hits {
		out[i] = strconv.Itoa(h.ID)
	}
	return strings.Join(out, ",")
}

func (e *engine) inspect(r *request, t *tenant) (*verdict, error) {
	tx := e.waf.NewTransaction()
	defer func() { _ = tx.Close() }()

	body := r.body
	header := r.header
	if t.binaryUploads && binaryUpload(header, body) {
		body = nil
		header = header.Clone()
		header.Del("Content-Type")
	}
	tx.ProcessConnection(r.client, 0, "", 0)
	tx.ProcessURI(r.uri, r.method, "HTTP/1.1")
	tx.SetServerName(r.host)
	tx.AddRequestHeader("Host", r.host)
	for name, values := range header {
		for _, value := range values {
			if name != "Content-Length" && name != "Transfer-Encoding" {
				tx.AddRequestHeader(name, value)
			}
		}
	}
	if len(body) > 0 || r.method != http.MethodGet && r.method != http.MethodHead {
		tx.AddRequestHeader("Content-Length", strconv.Itoa(len(body)))
	}
	tx.ProcessRequestHeaders()
	if len(body) > 0 {
		if _, _, err := tx.WriteRequestBody(body); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ProcessRequestBody(); err != nil {
		return nil, err
	}

	v := &verdict{}
	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		info, known := e.names[id]
		if !known || t.skips(id, r) || r.cut && !r.json() && (id == unreadableBody || id == ambiguousForm) {
			continue
		}
		points := info.Score
		if id < firstProtocolRule || id > lastProtocolRule {
			points *= matchCount(m, info.level)
		}
		v.add(info, points)
	}
	if state, ok := tx.(plugintypes.TransactionState); ok {
		r.vars = state.Variables()
		defer func() { r.vars = nil }()
	}
	for _, c := range t.custom {
		if !t.skips(c.ID, r) && c.matches(r) {
			v.add(c.info(), c.points())
		}
	}
	return v, nil
}

func matchCount(m types.MatchedRule, level int) int {
	n := 0
	for _, d := range m.MatchedDatas() {
		if d.ChainLevel() == level {
			n++
		}
	}
	return max(n, 1)
}

func binaryUpload(header http.Header, body []byte) bool {
	kind, _, err := mime.ParseMediaType(header.Get("Content-Type"))
	if err != nil || len(header.Values("Content-Type")) != 1 || utf8.Valid(body) {
		return false
	}
	switch kind {
	case "application/octet-stream", "application/pdf", "application/zip", "application/gzip", "application/x-gzip", "application/x-tar",
		"application/x-7z-compressed", "application/x-bzip2", "application/zstd", "application/vnd.rar", "application/wasm":
		return true
	}
	main, _, _ := strings.Cut(kind, "/")
	return main == "audio" || main == "video" || main == "font" || main == "image" && !strings.HasSuffix(kind, "+xml")
}
