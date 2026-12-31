package main

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

type request struct {
	method string
	uri    string
	host   string
	client string
	server string
	header http.Header
	body   []byte
	cut    bool
	vars   plugintypes.TransactionVariables
}

var addedByProxy = []string{"X-Forwarded-Method", "X-Forwarded-Uri", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "X-Forwarded-Server", "X-Forwarded-For", "X-Real-Ip"}

func forwarded(r *http.Request) *request {
	or := func(name, fallback string) string {
		if v := r.Header.Get(name); v != "" {
			return v
		}
		return fallback
	}
	client, _, _ := strings.Cut(r.Header.Get("X-Forwarded-For"), ",")
	out := &request{
		method: or("X-Forwarded-Method", r.Method),
		uri:    or("X-Forwarded-Uri", r.URL.RequestURI()),
		host:   or("X-Forwarded-Host", r.Host),
		client: strings.TrimSpace(client),
		server: r.Header.Get("X-Forwarded-Server"),
		header: r.Header.Clone(),
	}
	for _, name := range addedByProxy {
		out.header.Del(name)
	}
	return out
}

func (r *request) path() string {
	path, _, _ := strings.Cut(r.uri, "?")
	return path
}

func (r *request) query() string {
	_, query, _ := strings.Cut(r.uri, "?")
	return query
}

func (r *request) rerouted() bool {
	return r.header.Get("X-Original-Url") != "" || r.header.Get("X-Rewrite-Url") != ""
}

func (r *request) params(name string) []string {
	texts := []string{r.query()}
	if strings.HasPrefix(strings.ToLower(r.header.Get("Content-Type")), "application/x-www-form-urlencoded") {
		texts = append(texts, string(r.body))
	}
	out := []string{}
	for _, text := range texts {
		for pair := range strings.SplitSeq(text, "&") {
			key, value, _ := strings.Cut(pair, "=")
			if plain, err := url.QueryUnescape(key); err == nil {
				key = plain
			}
			if pair != "" && key == name {
				out = append(out, value)
			}
		}
	}
	return out
}

func (r *request) cookies(name string) []string {
	for _, line := range r.header.Values("Cookie") {
		for pair := range strings.SplitSeq(line, ";") {
			key, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
			if ok && strings.TrimSpace(key) == name {
				return []string{strings.TrimSpace(value)}
			}
		}
	}
	return nil
}

func (r *request) arguments(field string) []string {
	out := []string{}
	if r.vars == nil {
		return out
	}
	args := r.vars.ArgsGet()
	if field == "body" {
		args = r.vars.ArgsPost()
	}
	for _, m := range args.FindAll() {
		out = append(out, m.Value())
	}
	return out
}
