package main

import (
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	loggedURI = 512
	loggedID  = 128
	toolBody  = 1 << 20
)

//go:embed page.html
var blockPage string

type service struct {
	tenants *tenants
	gate    *gate
	metrics *metrics
}

func newService(t *tenants, g *gate) *service {
	return &service{tenants: t, gate: g, metrics: newMetrics()}
}

func (s *service) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, s.metrics.render(*s.tenants.loaded.Load()))
	})
	mux.HandleFunc("/check/{project}/{mode}", s.check)
	return mux
}

func (s *service) check(w http.ResponseWriter, r *http.Request) {
	project, mode := r.PathValue("project"), r.PathValue("mode")
	if !tenantName.MatchString(project) || mode != "enforce" && mode != "monitor" {
		answer(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	counted := project
	t := s.tenants.of(project)
	if t == nil {
		t, counted = &tenant{maxBody: defaultBody}, "unknown"
	}
	expected := t.maxBody
	if r.ContentLength >= 0 {
		expected = int(min(r.ContentLength, int64(t.maxBody)))
	}
	free, err := s.gate.holdBody(counted, expected)
	if err != nil {
		s.refuse(w, r, project, err)
		return
	}
	defer free()
	req := forwarded(r)
	if req.body, err = io.ReadAll(io.LimitReader(r.Body, int64(t.maxBody)+1)); err != nil {
		answer(w, http.StatusBadRequest, map[string]string{"error": "body"})
		return
	}
	req.shorten(t.maxBody)
	var v *verdict
	err = s.gate.run(counted, len(req.body), func() error {
		v, err = s.tenants.engine.inspect(req, t)
		return err
	})
	if err != nil {
		s.refuse(w, r, project, err)
		return
	}
	s.decide(w, req, project, counted, mode, v)
}

func (s *service) refuse(w http.ResponseWriter, r *http.Request, project string, err error) {
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, maxTenantBody))
	slog.Warn("request not inspected", "project", project, "error", err.Error())
	if errors.Is(err, errBusy) {
		answer(w, http.StatusServiceUnavailable, map[string]string{"error": "overloaded"})
		return
	}
	answer(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
}

func (s *service) decide(w http.ResponseWriter, r *request, project, counted, mode string, v *verdict) {
	flagged := v.blocks()
	blocked := flagged && mode == "enforce"
	decision, event := "allow", "hit"
	if blocked {
		decision, event = "block", "block"
	} else if flagged {
		decision, event = "monitor", "monitor"
	}
	s.metrics.record(counted, r.host, mode, decision, v.hits)
	id, rules := "none", "none"
	if len(v.hits) > 0 {
		id, rules = requestID(), v.ids()
		slog.Info("waf decision", "engine", "coraza", "event", event, "request_id", id, "project", project, "host", r.host, "client", r.client,
			"method", r.method, "uri", cut(r.uri, loggedURI), "rule", v.hits[0].ID, "rule_name", v.hits[0].Name, "rules", rules, "score", v.score, "mode", mode)
	}
	if blocked {
		block(w, r, id)
		return
	}
	s.logLive(r, project)
	h := w.Header()
	h.Set("X-Waf-Status", "pass")
	h.Set("X-Waf-Score", strconv.Itoa(v.score))
	h.Set("X-Waf-Flagged", strconv.FormatBool(flagged))
	h.Set("X-Waf-Rules", rules)
	h.Set("X-Waf-Request-Id", id)
	w.WriteHeader(http.StatusOK)
}

func (s *service) logLive(r *request, project string) {
	key := r.header.Get("Sec-Websocket-Key")
	kind := "websocket"
	if key == "" {
		if !strings.Contains(strings.ToLower(strings.Join(r.header.Values("Accept"), ",")), "text/event-stream") {
			return
		}
		kind = "events"
	}
	slog.Info("live connection", "event", "live", "kind", kind, "id", cut(key, loggedID), "project", project, "host", r.host, "uri", cut(r.path(), loggedURI), "server", cut(r.server, loggedID))
}

func block(w http.ResponseWriter, r *request, id string) {
	h := w.Header()
	h.Set("X-Waf-Status", "block")
	h.Set("X-Waf-Request-Id", id)
	h.Set("Cache-Control", "no-store")
	accept := r.header.Get("Accept")
	if strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/html") {
		answer(w, http.StatusForbidden, map[string]any{"blocked": true, "requestId": id})
		return
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	now := time.Now().UTC().Format("2006-01-02 15:04:05") + " UTC"
	page := strings.NewReplacer("{{REQUEST_ID}}", html.EscapeString(id), "{{HOST}}", html.EscapeString(r.host), "{{TIME}}", now)
	_, _ = page.WriteString(w, blockPage)
}

func requestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%X-%X", b[:4], b[4:])
}

func cut(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "…"
	}
	return s
}

func answer(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
