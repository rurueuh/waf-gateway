package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

var shared = func() *engine {
	slog.SetDefault(slog.New(slog.NewJSONHandler(io.Discard, nil)))
	e, err := newEngine()
	if err != nil {
		panic(err)
	}
	return e
}()

func browser(method, uri, contentType, body string) *request {
	r := &request{method: method, uri: uri, host: "shop.example", client: "203.0.113.9", header: http.Header{}, body: []byte(body)}
	r.header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0")
	r.header.Set("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8")
	if contentType != "" {
		r.header.Set("Content-Type", contentType)
	}
	return r
}

func verdictOf(t *testing.T, r *request, c tenantConfig) *verdict {
	t.Helper()
	settings, err := compileTenant(c)
	if err != nil {
		t.Fatal(err)
	}
	v, err := shared.inspect(r, settings)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestRulesAreDescribed(t *testing.T) {
	if len(shared.rules) < 100 || shared.version == "" {
		t.Fatalf("%d rules, version %q", len(shared.rules), shared.version)
	}
	for _, r := range shared.rules {
		if r.Name == "" || r.Severity == "" {
			t.Errorf("rule %d is not described: %+v", r.ID, r)
		}
	}
}

func TestOrdinaryRequestsPass(t *testing.T) {
	form := "--X\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nHoliday\r\n--X\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n\x89PNG\x00\xff\r\n--X--\r\n"
	many := "[" + strings.TrimSuffix(strings.Repeat(`{"a":1,"b":"text"},`, 3000), ",") + "]"
	cases := map[string]*request{
		"page":                   browser("GET", "/products?page=2&sort=price", "", ""),
		"encoded":                browser("GET", "/search?q=summer%20shoes%20%26%20hats", "", ""),
		"form":                   browser("POST", "/login", "application/x-www-form-urlencoded", "user=alice&remember=1"),
		"json":                   browser("POST", "/api/items", "application/json", `{"name":"Blue shirt","price":12.5,"tags":["a","b"]}`),
		"large json":             browser("POST", "/api/items", "application/json", many),
		"put":                    browser("PUT", "/api/items/3", "application/json", `{"name":"x"}`),
		"patch":                  browser("PATCH", "/api/items/3", "application/merge-patch+json", `{"name":"x"}`),
		"delete":                 browser("DELETE", "/api/items/3", "", ""),
		"post without body":      browser("POST", "/api/logout", "", ""),
		"multipart":              browser("POST", "/upload", "multipart/form-data; boundary=X", form),
		"multipart without body": browser("POST", "/upload", "multipart/form-data; boundary=X", ""),
		"json without body":      browser("POST", "/api/items", "application/json", ""),
	}
	socket := browser("GET", "/ws", "", "")
	socket.header.Set("Connection", "Upgrade")
	socket.header.Set("Upgrade", "websocket")
	socket.header.Set("Sec-Websocket-Key", "dGhlIHNhbXBsZQ==")
	cases["websocket"] = socket
	for name, r := range cases {
		if v := verdictOf(t, r, tenantConfig{}); len(v.hits) > 0 {
			t.Errorf("%s: %+v", name, v.hits)
		}
	}
}

func TestBinaryUploads(t *testing.T) {
	r := browser("PUT", "/files/a", "application/octet-stream", "\x00\x01\xff")
	if v := verdictOf(t, r, tenantConfig{}); !v.blocks() {
		t.Error("the content was not inspected")
	}
	if v := verdictOf(t, r, tenantConfig{BinaryUploads: true}); len(v.hits) > 0 {
		t.Errorf("%+v", v.hits)
	}
	text := browser("PUT", "/files/a", "application/octet-stream", "a=x\x00y")
	if v := verdictOf(t, text, tenantConfig{BinaryUploads: true}); !v.blocks() {
		t.Error("text sent as a binary file was not inspected")
	}
}

func TestScoreIsTheOneOfTheRuleSet(t *testing.T) {
	odd := func(change func(*request)) *request {
		r := browser("GET", "/", "", "")
		change(r)
		return r
	}
	cases := map[string]*request{
		"trace":           browser("TRACE", "/", "", ""),
		"backup":          browser("GET", "/index.php.bak", "", ""),
		"dotenv":          browser("GET", "/.env", "", ""),
		"numeric host":    odd(func(r *request) { r.host = "203.0.113.1" }),
		"nothing":         odd(func(r *request) { r.header.Del("User-Agent"); r.header.Del("Accept"); r.host = "203.0.113.1" }),
		"null bytes":      browser("GET", "/?a=x%00y&b=x%00y&c=x%00y", "", ""),
		"climbing paths":  browser("GET", "/?a=../../../x&b=../../../y", "", ""),
		"line breaks":     browser("GET", "/?a=x%0d%0aSet-Cookie:%20a=b", "", ""),
		"several headers": odd(func(r *request) { r.header.Set("X-Http-Method", "PUT"); r.header.Set("Proxy", "a") }),
	}
	for name, r := range cases {
		v := verdictOf(t, r, tenantConfig{})
		if len(v.hits) == 0 {
			t.Errorf("%s: no rule matched", name)
		}
		if own := crsScore(t, r); own*blockScore/crsPoints != v.score {
			t.Errorf("%s: score %d, the rule set says %d (%s)", name, v.score, own, v.ids())
		}
	}
}

func crsScore(t *testing.T, r *request) int {
	t.Helper()
	tx := shared.waf.NewTransaction()
	defer func() { _ = tx.Close() }()
	tx.ProcessConnection(r.client, 0, "", 0)
	tx.ProcessURI(r.uri, r.method, "HTTP/1.1")
	tx.AddRequestHeader("Host", r.host)
	for name := range r.header {
		tx.AddRequestHeader(name, r.header.Get(name))
	}
	if r.method != "GET" {
		tx.AddRequestHeader("Content-Length", "0")
	}
	tx.ProcessRequestHeaders()
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatal(err)
	}
	score := tx.(plugintypes.TransactionState).Variables().TX().Get("blocking_inbound_anomaly_score")
	if len(score) == 0 {
		t.Fatal("no score")
	}
	n, err := strconv.Atoi(score[0])
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestUnreadableBodyIsBlocked(t *testing.T) {
	for name, r := range map[string]*request{
		"json": browser("POST", "/api", "application/json", `{"a":`),
		"form": browser("POST", "/api", "multipart/form-data; boundary=X", "--X\r\nbroken"),
	} {
		if v := verdictOf(t, r, tenantConfig{}); !v.blocks() {
			t.Errorf("%s passed", name)
		}
	}
}

func TestDisabledRulesAndExceptions(t *testing.T) {
	first := verdictOf(t, browser("GET", "/files/index.php.bak", "", ""), tenantConfig{})
	if !first.blocks() {
		t.Fatal("not blocked")
	}
	id := first.hits[0].ID
	if v := verdictOf(t, browser("GET", "/files/index.php.bak", "", ""), tenantConfig{Disabled: []int{id}}); v.blocks() {
		t.Error("the disabled rule still blocks")
	}
	except := tenantConfig{Exceptions: []string{strconv.Itoa(id) + "=/files"}}
	rerouted := browser("GET", "/files/a.bak", "", "")
	rerouted.header.Set("X-Original-Url", "/admin")
	for _, c := range []struct {
		r       *request
		blocked bool
	}{
		{browser("GET", "/files/a.bak", "", ""), false},
		{browser("GET", "/files/a.bak?x=1", "", ""), false},
		{browser("GET", "/filesystem/a.bak", "", ""), true},
		{browser("GET", "/files/../a.bak", "", ""), true},
		{browser("GET", "/files/%2e%2e/a.bak", "", ""), true},
		{browser("GET", "/files//a.bak", "", ""), true},
		{browser("GET", "/files;x/a.bak", "", ""), true},
		{rerouted, true},
	} {
		if v := verdictOf(t, c.r, except); v.blocks() != c.blocked {
			t.Errorf("%s: blocked %v, hits %s", c.r.uri, v.blocks(), v.ids())
		}
	}
	for _, bad := range []string{"920440", "x=/a", "1=/", "1=a", "1=/a/../b", "1=/a?b", "1=/a//b"} {
		if _, err := parseException(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestCustomRules(t *testing.T) {
	r := browser("POST", "/Admin/Panel?id=5&id=7&name=a%20b", "application/x-www-form-urlencoded", "user=alice&note=hello")
	r.header.Set("Cookie", "theme=dark; session=abc")
	r.header.Add("X-Team", "red")
	r.header.Add("X-Team", "blue")
	cases := []struct {
		c    condition
		want bool
	}{
		{condition{Field: "path", Op: "starts_with", Value: "/Admin"}, true},
		{condition{Field: "path", Op: "starts_with", Value: "/admin"}, false},
		{condition{Field: "path", Op: "starts_with", Value: "/ADMIN", IgnoreCase: true}, true},
		{condition{Field: "path", Op: "ends_with", Value: "Panel"}, true},
		{condition{Field: "uri", Op: "contains", Value: "id=7"}, true},
		{condition{Field: "query", Op: "equals", Value: "id=5&id=7&name=a%20b"}, true},
		{condition{Field: "method", Op: "in", Value: "PUT, POST"}, true},
		{condition{Field: "host", Op: "not_equals", Value: "shop.example"}, false},
		{condition{Field: "client_ip", Op: "matches", Value: `^203\.0\.113\.`}, true},
		{condition{Field: "param", Name: "id", Op: "equals", Value: "7"}, true},
		{condition{Field: "param", Name: "id", Op: "not_equals", Value: "7"}, false},
		{condition{Field: "param", Name: "user", Op: "equals", Value: "alice"}, true},
		{condition{Field: "param", Name: "gone", Op: "len_lt", Value: "1"}, true},
		{condition{Field: "cookie", Name: "session", Op: "equals", Value: "abc"}, true},
		{condition{Field: "header", Name: "x-team", Op: "equals", Value: "blue"}, true},
		{condition{Field: "header", Name: "X-Team", Op: "equals", Value: "green", Negate: true}, true},
		{condition{Field: "body", Op: "len_gt", Value: "10"}, true},
		{condition{Field: "content_type", Op: "contains", Value: "json"}, false},
		{condition{Field: "user_agent", Op: "contains", Value: "firefox", IgnoreCase: true}, true},
		{condition{Field: "query", Op: "sqli"}, false},
		{condition{Field: "body", Op: "xss"}, false},
		{condition{Field: "path", Op: "traversal"}, false},
	}
	for _, c := range cases {
		rule := customRule{ID: 1000001, Name: "r", Enabled: true, Action: "block", Conditions: []condition{c.c}}
		v := verdictOf(t, r, tenantConfig{Managed: []customRule{rule}})
		if v.blocks() != c.want {
			t.Errorf("%+v: %v", c.c, v.blocks())
		}
	}
	yes, no := condition{Field: "method", Op: "equals", Value: "POST"}, condition{Field: "method", Op: "equals", Value: "GET"}
	for _, c := range []struct {
		match string
		list  []condition
		want  bool
	}{{"all", []condition{yes, no}, false}, {"any", []condition{no, yes}, true}, {"all", []condition{yes, yes}, true}, {"any", []condition{no, no}, false}} {
		rule := customRule{ID: 1000001, Enabled: true, Action: "block", Match: c.match, Conditions: c.list}
		if v := verdictOf(t, r, tenantConfig{Managed: []customRule{rule}}); v.blocks() != c.want {
			t.Errorf("%s %v", c.match, c.list)
		}
	}
	log := customRule{ID: 1000001, Enabled: true, Action: "log", Conditions: []condition{yes}}
	if v := verdictOf(t, r, tenantConfig{Managed: []customRule{log}}); v.blocks() || len(v.hits) != 1 {
		t.Error("a log rule must only be recorded")
	}
}

func files(t *testing.T, dir, project, text string) {
	t.Helper()
	name := "namespace_" + project + ".configmap_" + project + "-waf-tenant.coraza.json"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestServiceAnswersTheProxy(t *testing.T) {
	dir := t.TempDir()
	files(t, dir, "shop", `{"managed":[{"id":1000001,"name":"no-marker","enabled":true,"action":"block","conditions":[{"field":"body","op":"contains","value":"marker"}]},{"id":1000002,"name":"ldap","enabled":true,"action":"block","conditions":[{"field":"body","op":"ldap"}]}],"maxBody":2000}`)
	list := newTenants(shared, dir, "{tenant}-waf-tenant")
	list.reload()
	s := newService(list, newGate())
	server := httptest.NewServer(s.routes())
	defer server.Close()
	ask := func(path, uri, accept, body string) *http.Response {
		req, _ := http.NewRequest("POST", server.URL+path, strings.NewReader(body))
		req.Header.Set("X-Forwarded-Uri", uri)
		req.Header.Set("X-Forwarded-Method", "POST")
		req.Header.Set("X-Forwarded-Host", "shop.example")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("User-Agent", "test")
		req.Header.Set("Accept", accept)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = res.Body.Close() })
		return res
	}
	for _, c := range []struct {
		path, body string
		status     int
		flagged    string
	}{
		{"/check/shop/enforce", "a=1", 200, "false"},
		{"/check/shop/enforce", "a=marker", 403, ""},
		{"/check/shop/monitor", "a=marker", 200, "true"},
		{"/check/other/enforce", "a=marker", 200, "false"},
		{"/check/shop/off", "a=1", 404, ""},
		{"/check/Shop/enforce", "a=1", 404, ""},
	} {
		res := ask(c.path, "/form", "text/html", c.body)
		if res.StatusCode != c.status || res.Header.Get("X-Waf-Flagged") != c.flagged {
			t.Errorf("%s %s: %d %q", c.path, c.body, res.StatusCode, res.Header.Get("X-Waf-Flagged"))
		}
	}
	res := ask("/check/shop/enforce", "/form", "application/json", "a=marker")
	var body struct {
		Blocked   bool   `json:"blocked"`
		RequestID string `json:"requestId"`
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil || !body.Blocked || len(body.RequestID) != 17 {
		t.Errorf("%+v %v", body, err)
	}
	page, _ := io.ReadAll(ask("/check/shop/enforce", "/form", "text/html", "a=marker").Body)
	if !strings.Contains(string(page), "shop.example") || strings.Contains(string(page), "{{") {
		t.Error("block page is not filled in")
	}
	files(t, dir, "shop", `{"managed": broken`)
	list.reload()
	if ask("/check/shop/enforce", "/form", "text/html", "a=marker").StatusCode != 403 {
		t.Error("the last good settings are lost")
	}
	metrics, _ := http.Get(server.URL + "/metrics")
	text, _ := io.ReadAll(metrics.Body)
	_ = metrics.Body.Close()
	for _, line := range []string{`waf_tenant_config_ok{project="shop"} 0`, `waf_requests_total{project="unknown",host="shop.example",mode="enforce",decision="allow"} 1`, `rule="1000001",name="no-marker"`} {
		if !strings.Contains(string(text), line) {
			t.Errorf("missing %s in\n%s", line, text)
		}
	}
}

func TestTools(t *testing.T) {
	list := newTenants(shared, t.TempDir(), "{tenant}-waf-tenant")
	server := httptest.NewServer(newService(list, newGate()).toolRoutes())
	defer server.Close()
	post := func(path, body string) string {
		res, err := http.Post(server.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		text, _ := io.ReadAll(res.Body)
		return string(text)
	}
	rules := `"managed":[{"id":1000001,"name":"a","enabled":true,"action":"block","conditions":[{"field":"path","op":"equals","value":"/x"}]},{"id":1000002,"name":"b","enabled":true,"action":"block","conditions":[{"field":"path","op":"ssrf"}]}]`
	if got := post("/validate", "{"+rules+"}"); !strings.Contains(got, `"skipped":[{"id":1000002`) || !strings.Contains(got, `"id":1000001`) {
		t.Error(got)
	}
	if got := post("/scan", `{"method":"GET","uri":"/x","host":"shop.example","headers":{"user-agent":"a","accept":"*/*"},`+rules+"}"); !strings.Contains(got, `"decision":"block"`) || !strings.Contains(got, `"id":1000001`) {
		t.Error(got)
	}
}

func BenchmarkPage(b *testing.B) {
	r := browser("GET", "/products?page=2&sort=price", "", "")
	for b.Loop() {
		if _, err := shared.inspect(r, &tenant{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkJSON100KB(b *testing.B) {
	r := browser("POST", "/api", "application/json", "["+strings.TrimSuffix(strings.Repeat(`{"title":"Blue shirt","note":"A short sentence about it"},`, 1700), ",")+"]")
	for b.Loop() {
		if _, err := shared.inspect(r, &tenant{}); err != nil {
			b.Fatal(err)
		}
	}
}

func TestLargeBodiesLeaveRoomForPages(t *testing.T) {
	for _, slots := range []int{2, 3, 4, 16} {
		t.Run(strconv.Itoa(slots), func(t *testing.T) {
			g := gateOf(slots)
			started, end, large := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			go func() {
				_ = g.run("shop", largeBody+1, func() error { close(started); <-end; return nil })
			}()
			<-started
			go func() { large <- g.run("shop", largeBody+1, func() error { return nil }) }()
			if slots >= 4 {
				if err := g.run("blog", largeBody+1, func() error { return nil }); err != nil {
					t.Errorf("a large body of another project: %v", err)
				}
			}
			if err := g.run("shop", 0, func() error { return nil }); err != nil {
				t.Errorf("a page of the same project: %v", err)
			}
			select {
			case <-large:
				t.Error("two large bodies of one project were read at once")
			default:
			}
			close(end)
			if err := <-large; err != nil {
				t.Errorf("the second large body: %v", err)
			}
		})
	}
}
