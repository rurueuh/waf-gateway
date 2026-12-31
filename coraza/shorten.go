package main

import (
	"bytes"
	"mime"
	"strings"
	"unicode/utf8"
)

const checkedText = 128 << 10

func (r *request) kind() string {
	kind, _, _ := mime.ParseMediaType(r.header.Get("Content-Type"))
	return kind
}

func (r *request) json() bool {
	kind := r.kind()
	return strings.HasPrefix(kind, "application/") && strings.HasSuffix(kind, "json")
}

func (r *request) shorten(limit int) {
	if r.kind() != "multipart/form-data" {
		limit = min(limit, checkedText)
	}
	if len(r.body) <= limit {
		return
	}
	for back := 0; back < utf8.UTFMax && limit > 0 && !utf8.RuneStart(r.body[limit]); back++ {
		limit--
	}
	r.body, r.cut = r.body[:limit], true
	if r.json() {
		r.body = closeJSON(r.body)
	}
}

func closeJSON(body []byte) []byte {
	var open []byte
	var text, escaped, key, name bool
	for _, b := range body {
		switch {
		case escaped:
			escaped = false
		case text:
			escaped = b == '\\'
			text = b != '"'
		case b == '"':
			text, name = true, key
		case b == '{' || b == '[':
			open, key = append(open, b), b == '{'
		case b == '}' || b == ']':
			if len(open) > 0 {
				open = open[:len(open)-1]
			}
			key, name = false, false
		case b == ',':
			key = len(open) > 0 && open[len(open)-1] == '{'
		case b == ':':
			key, name = false, false
		}
	}
	out := bytes.Clone(body)
	if text {
		out = append(dropPartialEscape(out, escaped), '"')
	} else {
		out = bytes.TrimRight(out, " \t\r\n")
		if len(out) > 0 && !bytes.ContainsRune([]byte(`"}]`), rune(out[len(out)-1])) {
			out = bytes.TrimRight(out, "abcdefghijklmnopqrstuvwxyzE0123456789+-. \t\r\n")
			out = bytes.TrimSuffix(out, []byte(","))
			name = false
		}
	}
	if name {
		out = append(out, ":0"...)
	} else if bytes.HasSuffix(out, []byte(":")) {
		out = append(out, '0')
	}
	for i := len(open) - 1; i >= 0; i-- {
		out = append(out, open[i]+2)
	}
	return out
}

func dropPartialEscape(out []byte, escaped bool) []byte {
	if escaped {
		return out[:len(out)-1]
	}
	for back := 2; back <= 5 && back <= len(out); back++ {
		at := len(out) - back
		if out[at] == '\\' && out[at+1] == 'u' && slashes(out[:at+1])%2 == 1 {
			return out[:at]
		}
	}
	return out
}

func slashes(b []byte) int { return len(b) - len(bytes.TrimRight(b, `\\`)) }
