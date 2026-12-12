// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package rule

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// keyError reports a key in a rule that the rule schema does not define.
// File.Rules fills in Line from the rule file so the author can find the key.
type keyError struct {
	Prefix     string // context such as "do[0]: "
	Problem    string // what is wrong, such as `unknown field "befor" in func rule`
	Key        string // the key as written in the rule file
	Suggestion string // a close valid key, empty when there is none
	Line       int    // line of Key in the rule file, 0 when unknown
}

func (e *keyError) Error() string {
	msg := e.Prefix + e.Problem
	if e.Line > 0 {
		msg = fmt.Sprintf("line %d: %s", e.Line, msg)
	}
	if e.Suggestion != "" {
		msg += fmt.Sprintf("; did you mean %q?", e.Suggestion)
	}
	return msg
}

// newKeyError builds a keyError for key and suggests the closest of valid.
func newKeyError(prefix, problem, key string, valid []string) *keyError {
	return &keyError{Prefix: prefix, Problem: problem, Key: key, Suggestion: closest(key, valid)}
}

// unknownFieldRe matches the message yaml gives for a key that the target
// struct has no field for when KnownFields is on.
var unknownFieldRe = regexp.MustCompile(`^line \d+: field (\S+) not found in type (\S+)$`)

// decodeStrict decodes the flat rule in data into out and rejects any key
// that out has no field for. yaml.Unmarshal drops unknown keys, so a typo in
// a modifier payload or in where.file would otherwise leave a rule that
// loads fine but never does what its author meant.
func decodeStrict(data []byte, out any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	err := dec.Decode(out)
	if err == nil || errors.Is(err, io.EOF) {
		return nil
	}
	var typeErr *yaml.TypeError
	if !errors.As(err, &typeErr) {
		return err
	}
	// data is the flat rule that Normalize produced, not the user's file, so
	// the line yaml reports is meaningless to the author. Report the key
	// instead; File.Rules finds its line in the rule file.
	for _, msg := range typeErr.Errors {
		m := unknownFieldRe.FindStringSubmatch(msg)
		if m == nil {
			continue
		}
		key, typeName := m[1], m[2]
		if where := nestedBlock(typeName); where != "" {
			fields := yamlFields(reflect.TypeOf(out))[typeName]
			return newKeyError("", fmt.Sprintf("unknown field %q in %s", key, where), key, fields)
		}
		// The rule type is picked from the selectors present, so a valid
		// selector that the picked type has no field for clashes with one
		// of the others.
		if isValidSelector(key) {
			return &keyError{Problem: fmt.Sprintf(
				"where key %q cannot be combined with the other selectors of this rule", key), Key: key}
		}
		fields := yamlFields(reflect.TypeOf(out))[typeName]
		return newKeyError("", fmt.Sprintf("unknown field %q", key), key, fields)
	}
	return err
}

// yamlFields maps the name of every struct type reachable from t, as yaml
// prints it in errors, to the YAML keys that type accepts.
func yamlFields(t reflect.Type) map[string][]string {
	result := make(map[string][]string)
	var walk func(t reflect.Type)
	walk = func(t reflect.Type) {
		for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Map {
			t = t.Elem()
		}
		if t.Kind() != reflect.Struct {
			return
		}
		if _, seen := result[t.String()]; seen {
			return
		}
		result[t.String()] = nil
		result[t.String()] = structKeys(t, walk)
	}
	walk(t)
	return result
}

// structKeys returns the YAML keys of struct type t, flattening inline
// fields, and calls walk on the type of every field.
func structKeys(t reflect.Type, walk func(reflect.Type)) []string {
	var keys []string
	for f := range t.Fields() {
		if !f.IsExported() {
			continue
		}
		name, opts, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if name == "-" {
			continue
		}
		if strings.Contains(opts, "inline") {
			keys = append(keys, structKeys(f.Type, walk)...)
			continue
		}
		if name == "" {
			name = strings.ToLower(f.Name)
		}
		keys = append(keys, name)
		walk(f.Type)
	}
	return keys
}

// nestedBlock names the block of the rule schema that a nested type from a
// yaml error stands for, or returns "" for the rule itself and for types
// that are not worth naming.
func nestedBlock(typeName string) string {
	switch typeName {
	case "rule.WhereDef":
		return "where"
	case "rule.FilterDef":
		return "where.file"
	case "rule.FuncSignature":
		return "signature"
	default:
		return ""
	}
}

// closest returns the entry of valid nearest to key when it is close enough
// to be a likely typo and no other entry is as close. It returns "" rather
// than guess between equally close names.
func closest(key string, valid []string) string {
	best, bestDist, tie := "", -1, false
	for _, v := range valid {
		d := editDistance(key, v)
		switch {
		case bestDist < 0 || d < bestDist:
			best, bestDist, tie = v, d, false
		case d == bestDist && v != best:
			tie = true
		}
	}
	// Allow at most two edits, and fewer for short keys, so that "fnc"
	// suggests "func" but "id" does not suggest "kind".
	if bestDist < 1 || bestDist > 2 || 3*bestDist > len(key) || tie {
		return ""
	}
	return best
}

// editDistance returns the Levenshtein distance between a and b.
func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

// keyLine returns the line of the first mapping key named key in node, in
// document order, or 0 when there is none.
func keyLine(node *yaml.Node, key string) int {
	if node.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(node.Content); i += 2 {
			if node.Content[i].Value == key {
				return node.Content[i].Line
			}
			if line := keyLine(node.Content[i+1], key); line > 0 {
				return line
			}
		}
		return 0
	}
	for _, child := range node.Content {
		if line := keyLine(child, key); line > 0 {
			return line
		}
	}
	return 0
}
