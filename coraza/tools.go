package main

import (
	"encoding/json"
	"net/http"
	"net/textproto"
)

type validation struct {
	OK      bool       `json:"ok"`
	Rules   []ruleInfo `json:"rules"`
	Skipped []skipped  `json:"skipped"`
}

type skipped struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	Error string `json:"error"`
}

type scanRequest struct {
	tenantConfig
	Method  string            `json:"method"`
	URI     string            `json:"uri"`
	Host    string            `json:"host"`
	Client  string            `json:"client"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

type scanResult struct {
	Decision string `json:"decision"`
	Score    int    `json:"anomaly_score"`
	Hits     []hit  `json:"hits"`
}

func (s *service) toolRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /rules", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, http.StatusOK, map[string]any{"version": s.tenants.engine.version, "rules": s.tenants.engine.rules})
	})
	mux.HandleFunc("POST /validate", s.validate)
	mux.HandleFunc("POST /scan", s.scan)
	return mux
}

func read(w http.ResponseWriter, r *http.Request, into any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, toolBody)).Decode(into); err != nil {
		answer(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return false
	}
	return true
}

func (s *service) validate(w http.ResponseWriter, r *http.Request) {
	var body tenantConfig
	if !read(w, r, &body) {
		return
	}
	out := validation{OK: true, Rules: []ruleInfo{}, Skipped: []skipped{}}
	for _, c := range compileRules(body.Managed) {
		if c.problem != "" {
			out.Skipped = append(out.Skipped, skipped{c.ID, c.Name, c.problem})
			continue
		}
		out.Rules = append(out.Rules, c.info())
	}
	answer(w, http.StatusOK, out)
}

func (s *service) scan(w http.ResponseWriter, r *http.Request) {
	var body scanRequest
	if !read(w, r, &body) {
		return
	}
	t, err := compileTenant(body.tenantConfig)
	if err != nil {
		answer(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	req := &request{method: body.Method, uri: body.URI, host: body.Host, client: body.Client, header: http.Header{}, body: []byte(body.Body)}
	for name, value := range body.Headers {
		req.header[textproto.CanonicalMIMEHeaderKey(name)] = []string{value}
	}
	var v *verdict
	err = s.gate.run("tools", len(req.body), func() error {
		v, err = s.tenants.engine.inspect(req, t)
		return err
	})
	if err != nil {
		answer(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	decision := "allow"
	if v.blocks() {
		decision = "block"
	}
	hits := v.hits
	if hits == nil {
		hits = []hit{}
	}
	answer(w, http.StatusOK, scanResult{decision, v.score, hits})
}
