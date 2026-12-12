// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package rule

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadRules(t *testing.T, content string) ([]InstRule, error) {
	t.Helper()
	doc, err := ParseFile([]byte(content))
	require.NoError(t, err)
	return doc.Rules()
}

// TestRulesAcceptValidModifiers makes sure strict decoding still accepts a
// valid rule for every modifier.
func TestRulesAcceptValidModifiers(t *testing.T) {
	content := `
hooks:
  target: main
  where:
    func: Open
    file:
      has_func: init
  do:
    - inject_hooks:
        before: Before
        path: example.com/hooks
code:
  target: main
  where:
    func: Open
  do:
    - inject_code:
        raw: "_ = 1"
        order: 2
fields:
  target: main
  where:
    struct: T
  do:
    - add_struct_fields:
        new_field:
          - name: F
            type: string
newfile:
  target: main
  do:
    - add_file:
        file: new.go
        path: example.com/files
call:
  target: main
  where:
    function_call: fmt.Println
  do:
    - wrap_call:
        replace: "wrap({{ . }})"
directive:
  target: main
  where:
    directive: "otelc:span"
  do:
    - expand_directive:
        template: "_ = 1"
decl:
  target: main
  where:
    kind: var
    identifier: Client
  do:
    - assign_value:
        replace: "x"
literal:
  target: main
  where:
    struct_literal: io.LimitedReader
  do:
    - set_fields:
        field:
          - name: N
            wrap: "({{ . }}) * 2"
    - wrap_literal:
        pointer: "track({{ . }})"
`
	rules, err := loadRules(t, content)
	require.NoError(t, err)
	assert.Len(t, rules, 9)
}

func TestRulesRejectUnknownKeys(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr string
	}{
		{
			name: "typo in inject_hooks payload",
			content: `r:
  target: main
  where:
    func: Open
  do:
    - inject_hooks:
        befor: Before
        path: example.com/hooks
`,
			wantErr: `rule "r": line 7: unknown field "befor"; did you mean "before"?`,
		},
		{
			name: "typo in inject_code payload",
			content: `r:
  target: main
  where:
    func: Open
  do:
    inject_code:
      rwa: "_ = 1"
`,
			// rwa is two edits from raw, too many for a three-letter key.
			wantErr: `rule "r": line 7: unknown field "rwa"`,
		},
		{
			name: "typo in where.file",
			content: `r:
  target: main
  where:
    func: Open
    file:
      has_fnc: init
  do:
    inject_hooks:
      before: Before
      path: example.com/hooks
`,
			wantErr: `rule "r": line 6: unknown field "has_fnc" in where.file; did you mean "has_func"?`,
		},
		{
			name: "typo in signature",
			content: `r:
  target: main
  where:
    func: Open
    signature:
      arg: [string]
  do:
    inject_hooks:
      before: Before
      path: example.com/hooks
`,
			wantErr: `rule "r": line 6: unknown field "arg" in signature; did you mean "args"?`,
		},
		{
			name: "typo in add_struct_fields entry",
			content: `r:
  target: main
  where:
    struct: T
  do:
    add_struct_fields:
      new_field:
        - name: F
          typ: string
`,
			wantErr: `rule "r": line 9: unknown field "typ"`,
		},
		{
			name: "selector that does not fit the rule type",
			content: `r:
  target: main
  where:
    struct: T
    func: Open
  do:
    add_struct_fields:
      new_field:
        - name: F
          type: string
`,
			wantErr: `rule "r": line 5: where key "func" cannot be combined with the other selectors of this rule`,
		},
		{
			name: "typo in where selector",
			content: `r:
  target: main
  where:
    fnc: Open
  do:
    inject_hooks:
      before: Before
      path: example.com/hooks
`,
			wantErr: `rule "r": line 4: unsupported where key "fnc"; did you mean "func"?`,
		},
		{
			name: "typo in modifier, sequence form",
			content: `r:
  target: main
  where:
    func: Open
  do:
    - inject_hook:
        before: Before
        path: example.com/hooks
`,
			wantErr: `rule "r": line 6: do[0]: unsupported modifier "inject_hook"; did you mean "inject_hooks"?`,
		},
		{
			name: "typo in modifier, map form",
			content: `r:
  target: main
  where:
    func: Open
  do:
    wrap_cal:
      replace: "x"
`,
			wantErr: `rule "r": line 6: unsupported modifier "wrap_cal"; did you mean "wrap_call"?`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadRules(t, tt.content)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
			var ke *keyError
			assert.ErrorAs(t, err, &ke, "error should carry a *keyError")
		})
	}
}

// TestRulesNoSuggestionWhenNothingIsClose checks that a far-off key does not
// get a guess attached.
func TestRulesNoSuggestionWhenNothingIsClose(t *testing.T) {
	_, err := loadRules(t, `r:
  target: main
  where:
    func: Open
  do:
    inject_hooks:
      before: Before
      path: example.com/hooks
      colour: blue
`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `rule "r": line 9: unknown field "colour"`)
	assert.NotContains(t, err.Error(), "did you mean")
}

func TestClosest(t *testing.T) {
	valid := []string{"before", "after", "path", "func", "kind", "recv"}
	tests := []struct {
		key  string
		want string
	}{
		{key: "befor", want: "before"},
		{key: "aftr", want: "after"},
		{key: "pth", want: "path"},
		{key: "fnc", want: "func"},
		{key: "Before", want: "before"},
		{key: "colour", want: ""},
		{key: "id", want: ""}, // two edits from kind, too far for two letters
		{key: "", want: ""},
		{key: "path", want: ""}, // an exact match is not a typo
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, closest(tt.key, valid), "closest(%q)", tt.key)
	}
}

func TestClosestRefusesTies(t *testing.T) {
	// "kin" is one edit from both kind and king.
	assert.Empty(t, closest("kin", []string{"kind", "king"}))
}

func TestEditDistance(t *testing.T) {
	assert.Equal(t, 0, editDistance("func", "func"))
	assert.Equal(t, 1, editDistance("fnc", "func"))
	assert.Equal(t, 1, editDistance("inject_hook", "inject_hooks"))
	assert.Equal(t, 3, editDistance("", "abc"))
	assert.Equal(t, 3, editDistance("kitten", "sitting"))
}

func TestNestedBlock(t *testing.T) {
	assert.Equal(t, "where.file", nestedBlock("rule.FilterDef"))
	assert.Equal(t, "where", nestedBlock("rule.WhereDef"))
	assert.Equal(t, "signature", nestedBlock("rule.FuncSignature"))
	assert.Empty(t, nestedBlock("rule.InstFuncRule"))
}
