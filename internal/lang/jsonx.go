// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package lang

// JSON read from a container: nesting is capped before decoding, a UTF-8
// BOM is accepted as most JSON readers do, and objects whose
// key order matters (the reference iterates dicts in file order) are
// decoded as ordered key/value lists of raw values, decoded lazily, so a
// 64 MiB lockfile never becomes one large interface{} tree.

import (
	"bytes"
	"encoding/json"
	"errors"
	"unicode/utf8"
)

const maxJSONDepth = 256

var errJSONDepth = errors.New("JSON nested too deeply")

// checkJSONDepth refuses documents nested deeper than max; it does not
// validate the syntax, json.Unmarshal does.
func checkJSONDepth(b []byte, max int) error {
	depth := 0
	inStr := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inStr {
			if c == '\\' {
				i++
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '[', '{':
			depth++
			if depth > max {
				return errJSONDepth
			}
		case ']', '}':
			depth--
		}
	}
	return nil
}

func stripBOM(b []byte) []byte {
	return bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
}

// ParseJSON validates and depth-checks b and returns it as a raw value.
func ParseJSON(b []byte) (json.RawMessage, error) {
	b = stripBOM(b)
	if err := checkJSONDepth(b, maxJSONDepth); err != nil {
		return nil, err
	}
	b = bytes.TrimSpace(b)
	// json.loads(bytes) decodes strictly: invalid UTF-8 is an error there.
	if !utf8.Valid(b) || !json.Valid(b) {
		return nil, errors.New("invalid JSON")
	}
	return json.RawMessage(b), nil
}

type kv struct {
	k string
	v json.RawMessage
}

// objectKVs decodes a JSON object into its members in file order; a
// repeated key keeps its first position and its last value. ok is false when raw is not an object.
func objectKVs(raw json.RawMessage) ([]kv, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return nil, false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil {
		return nil, false
	}
	out := make([]kv, 0, len(m))
	pos := make(map[string]int, len(m))
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, false
		}
		k, _ := t.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, false
		}
		if i, ok := pos[k]; ok {
			out[i].v = v
			continue
		}
		pos[k] = len(out)
		out = append(out, kv{k, v})
	}
	return out, true
}

// object decodes raw into a map; ok false when it is not an object.
func object(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return nil, false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil, false
	}
	return m, true
}

func array(raw json.RawMessage) ([]json.RawMessage, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '[' {
		return nil, false
	}
	var a []json.RawMessage
	if json.Unmarshal(raw, &a) != nil {
		return nil, false
	}
	return a, true
}

// str returns a JSON string member; ok false when absent or not a string.
func str(m map[string]json.RawMessage, k string) (string, bool) {
	raw, ok := m[k]
	if !ok {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// truthy is whether a JSON value is set: not null, false, 0, "" or empty.
func truthy(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	switch {
	case len(raw) == 0:
		return false
	case bytes.Equal(raw, []byte("null")), bytes.Equal(raw, []byte("false")),
		bytes.Equal(raw, []byte(`""`)), bytes.Equal(raw, []byte("[]")), bytes.Equal(raw, []byte("{}")):
		return false
	case raw[0] == '[' || raw[0] == '{':
		var x interface{}
		if json.Unmarshal(raw, &x) != nil {
			return false
		}
		switch v := x.(type) {
		case []interface{}:
			return len(v) > 0
		case map[string]interface{}:
			return len(v) > 0
		}
	case raw[0] == '"':
		var s string
		json.Unmarshal(raw, &s)
		return s != ""
	default:
		var f float64
		if json.Unmarshal(raw, &f) == nil {
			return f != 0
		}
	}
	return true
}
