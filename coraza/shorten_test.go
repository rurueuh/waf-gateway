package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCutJSONStaysReadable(t *testing.T) {
	whole := `{"name":"a \"b\" \u00e9 \\","list":[1,-2.5e3,true,null,{"x":[],"y":{}}],"last":"end"}`
	for n := 1; n <= len(whole); n++ {
		if got := closeJSON([]byte(whole[:n])); !json.Valid(got) {
			t.Errorf("%s became %s", whole[:n], got)
		}
	}
	if got := string(closeJSON([]byte(`{"a":"first","b":"sec`))); got != `{"a":"first","b":"sec"}` {
		t.Error(got)
	}
}

func TestLongBodies(t *testing.T) {
	dir := t.TempDir()
	files(t, dir, "shop", `{"managed":[{"id":1000001,"name":"no-marker","enabled":true,"action":"block","conditions":[{"field":"body","op":"contains","value":"marker"}]}],"maxBody":300000}`)
	list := newTenants(shared, dir, "{tenant}-waf-tenant")
	list.reload()
	handler := newService(list, newGate()).routes()
	words := func(n int) string { return strings.Repeat("hello world ", n/12) }
	form := func(content string) string {
		return "--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\n" + content + "\r\n--x--\r\n"
	}
	for _, c := range []struct {
		name, kind, body string
		status           int
	}{
		{"json", "application/json", `{"text":"` + words(200000) + `"}`, 200},
		{"json over the limit", "application/json", `{"text":"` + words(400000) + `"}`, 200},
		{"json with a rule in the first part", "application/json", `{"a":"marker","text":"` + words(400000) + `"}`, 403},
		{"form", "application/x-www-form-urlencoded", "text=" + strings.ReplaceAll(words(400000), " ", "+"), 200},
		{"small file", "multipart/form-data; boundary=x", form(words(100000)), 200},
		{"file over the limit", "multipart/form-data; boundary=x", form(words(400000)), 200},
		{"broken json", "application/json", `{"text":`, 403},
	} {
		start := time.Now()
		r := httptest.NewRequest("POST", "/check/shop/enforce", strings.NewReader(c.body))
		r.Header = http.Header{"X-Forwarded-Uri": {"/api"}, "X-Forwarded-Method": {"POST"}, "X-Forwarded-Host": {"shop.example"}, "Content-Type": {c.kind}, "User-Agent": {"test"}, "Accept": {"*/*"}}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		t.Log(c.name, time.Since(start).Round(time.Millisecond))
		if w.Code != c.status {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.status)
		}
	}
}

func TestPagesDoNotWaitForUploads(t *testing.T) {
	g := newGate()
	free, err := g.holdBody("shop", projectBodies)
	if err != nil {
		t.Fatal(err)
	}
	defer free()
	for _, size := range []int{0, largeBody} {
		start := time.Now()
		if _, err := g.holdBody("shop", size); err != nil || time.Since(start) > time.Second {
			t.Fatalf("a body of %d bytes waited %s: %v", size, time.Since(start), err)
		}
	}
}
