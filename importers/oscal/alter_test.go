// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package oscal

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/policylabs/compliance"
)

// alteringProfile writes a profile of all the test catalog with a modify
// section.
func alteringProfile(modify string) []byte {
	return fmt.Appendf(nil, `{"profile": {
  "uuid": "0b1f6a54-4d0e-4d52-9a57-6d5a6f6f2b22",
  "metadata": {"title": "Test Profile", "version": "v1", "oscal-version": "1.1.3", "last-modified": "2026-01-15T10:00:00Z"},
  "imports": [{"href": "catalog.json", "include-all": {}}],
  "modify": %s
}}`, modify)
}

// alters writes the modify section of an alteration of a control.
func alters(control, alteration string) string {
	return fmt.Sprintf(`{"alters": [{"control-id": %q, %s}]}`, control, alteration)
}

// texts returns the requirements of a control as "id: text".
func texts(t *testing.T, fw *compliance.Framework, control string) []string {
	t.Helper()
	c := fw.Control(control)
	require.NotNil(t, c, control)
	ret := make([]string, 0, len(c.Requirements))
	for _, r := range c.Requirements {
		ret = append(ret, r.ID+": "+r.Text)
	}
	return ret
}

func TestProfileRemoves(t *testing.T) {
	t.Parallel()
	docs := testDocuments(t)
	for _, tc := range []struct {
		name, control, removes string
		expect                 []string
	}{
		{
			// A requirement keeps the number it has in the catalog when
			// the one before it goes
			name: "by-name", control: "TEST-XX-01", removes: `{"by-name": "recommendation"}`,
			expect: []string{"TEST-XX-01.02: It MUST be done."},
		},
		{
			// A part is found at any depth. The recommendation of the
			// requirement removed is not read as one.
			name: "by-id", control: "TEST-AC-02", removes: `{"by-id": "TEST-AC-02_smt.a"}`,
			expect: []string{"TEST-AC-02.02: Keys MUST be rotated."},
		},
		{
			name: "by-item-name", control: "TEST-XX-01", removes: `{"by-item-name": "part"}`,
			expect: []string{},
		},
		{
			// Everything a removal names has to match
			name: "all-match", control: "TEST-AC-02", removes: `{"by-name": "item", "by-id": "other.b"}`,
			expect: []string{"TEST-AC-02_smt.a: Keys MUST expire."},
		},
		{
			name: "no-match", control: "TEST-AC-02", removes: `{"by-name": "item", "by-id": "nope"}`,
			expect: []string{"TEST-AC-02_smt.a: Keys MUST expire.", "TEST-AC-02.02: Keys MUST be rotated."},
		},
		{
			// Parts are not props: a kind narrows what a name matches
			name: "other-kind", control: "TEST-XX-01", removes: `{"by-item-name": "prop", "by-name": "statement"}`,
			expect: []string{"TEST-XX-01.01: Nothing before it to attach to.", "TEST-XX-01.02: It MUST be done."},
		},
		{
			name: "by-class-and-ns", control: "TEST-XX-01", removes: `{"by-class": "nope"}, {"by-ns": "https://example.com/ns"}`,
			expect: []string{"TEST-XX-01.01: Nothing before it to attach to.", "TEST-XX-01.02: It MUST be done."},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			modify := alters(tc.control, `"removes": [`+tc.removes+`]`)
			fw, err := ParseProfile(alteringProfile(modify), docs.resolve)
			require.NoError(t, err)
			require.Equal(t, tc.expect, texts(t, fw, tc.control))
			require.Len(t, fw.Controls, 4)
		})
	}

	// The statement of a control with controls nested is its objective
	fw, err := ParseProfile(alteringProfile(alters("TEST-AC-01", `"removes": [{"by-id": "TEST-AC-01_smt"}]`)), docs.resolve)
	require.NoError(t, err)
	require.Empty(t, fw.Control("TEST-AC-01").Objective)
	require.Len(t, fw.Control("TEST-AC-01").Requirements, 2)

	// A control nested in another is altered too
	fw, err = ParseProfile(alteringProfile(alters("TEST-AC-01.01", `"removes": [{"by-name": "guidance"}]`)), docs.resolve)
	require.NoError(t, err)
	require.Empty(t, fw.Control("TEST-AC-01").Requirements[0].Recommendation)
	require.Equal(t, "The system MUST require MFA.", fw.Control("TEST-AC-01").Requirements[0].Text)

	_, err = ParseProfile(alteringProfile(alters("TEST-XX-01", `"removes": [{"remarks": "what?"}]`)), docs.resolve)
	require.ErrorIs(t, err, ErrUnsupportedProfile)
}

func TestProfileAdds(t *testing.T) {
	t.Parallel()
	docs := testDocuments(t)
	const (
		expire = "TEST-AC-02_smt.a: Keys MUST expire."
		rotate = "TEST-AC-02.02: Keys MUST be rotated."
		added  = `"parts": [{"id": "TEST-AC-02_smt.x", "name": "item", "prose": "Keys MUST be long."}]`
		long   = "TEST-AC-02_smt.x: Keys MUST be long."
	)
	for _, tc := range []struct {
		name, control, adds string
		expect              []string
	}{
		{
			// A requirement added takes a number none has, wherever it
			// goes, and those of the catalog keep theirs
			name: "ending", control: "TEST-XX-01", adds: `{"parts": [{"name": "item", "prose": "More."}]}`,
			expect: []string{
				"TEST-XX-01.01: Nothing before it to attach to.", "TEST-XX-01.02: It MUST be done.", "TEST-XX-01.03: More.",
			},
		},
		{
			name: "starting", control: "TEST-XX-01",
			adds: `{"position": "starting", "parts": [{"name": "item", "prose": "More."}]}`,
			expect: []string{
				"TEST-XX-01.03: More.", "TEST-XX-01.01: Nothing before it to attach to.", "TEST-XX-01.02: It MUST be done.",
			},
		},
		{
			name: "to-a-control-with-none", control: "TEST-XX-02", adds: `{"parts": [{"name": "statement", "prose": "Do it."}]}`,
			expect: []string{"TEST-XX-02.01: Do it."},
		},
		{
			name: "before", control: "TEST-AC-02", adds: `{"by-id": "TEST-AC-02_smt.a", "position": "before", ` + added + `}`,
			expect: []string{long, expire, rotate},
		},
		{
			name: "after", control: "TEST-AC-02", adds: `{"by-id": "TEST-AC-02_smt.a", "position": "after", ` + added + `}`,
			expect: []string{expire, long, rotate},
		},
		{
			name: "in-starting", control: "TEST-AC-02", adds: `{"by-id": "TEST-AC-02_smt", "position": "starting", ` + added + `}`,
			expect: []string{long, expire, rotate},
		},
		{
			// In the part named, which is the default
			name: "in-ending", control: "TEST-AC-02", adds: `{"by-id": "TEST-AC-02_smt", ` + added + `}`,
			expect: []string{expire, rotate, long},
		},
		{
			// What says nothing of what a control asks for changes nothing
			name: "props-links-params", control: "TEST-AC-02",
			adds: `{"props": [{"name": "priority", "value": "P1"}], "links": [{"href": "#x", "rel": "related"}],
				"params": [{"id": "p1", "label": "days"}]},
				{"by-id": "TEST-AC-02_smt.a", "props": [{"name": "priority", "value": "P1"}]}`,
			expect: []string{expire, rotate},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			modify := alters(tc.control, `"adds": [`+tc.adds+`]`)
			fw, err := ParseProfile(alteringProfile(modify), docs.resolve)
			require.NoError(t, err)
			require.Equal(t, tc.expect, texts(t, fw, tc.control))
		})
	}

	// A title replaces the one of the control
	fw, err := ParseProfile(alteringProfile(alters("TEST-AC-02", `"adds": [{"title": "Rotate keys often"}]`)), docs.resolve)
	require.NoError(t, err)
	require.Equal(t, "Rotate keys often", fw.Control("TEST-AC-02").Title)

	// Removals go before additions: a part is replaced
	fw, err = ParseProfile(alteringProfile(alters("TEST-XX-01",
		`"adds": [{"parts": [{"name": "statement", "prose": "It MUST be done twice."}]}], "removes": [{"by-item-name": "part"}]`,
	)), docs.resolve)
	require.NoError(t, err)
	require.Equal(t, []string{"TEST-XX-01.01: It MUST be done twice."}, texts(t, fw, "TEST-XX-01"))

	for _, adds := range []string{
		`{"by-id": "nope", "parts": [{"name": "item", "prose": "More."}]}`,
		`{"position": "middle", "parts": [{"name": "item", "prose": "More."}]}`,
	} {
		_, err = ParseProfile(alteringProfile(alters("TEST-XX-01", `"adds": [`+adds+`]`)), docs.resolve)
		require.ErrorIs(t, err, ErrUnsupportedProfile, adds)
	}
}

func TestProfileModify(t *testing.T) {
	t.Parallel()
	docs := testDocuments(t)
	catalog, err := ParseFile(testCatalog)
	require.NoError(t, err)

	// Setting parameters changes nothing, nor does altering a control
	// that is not there
	for _, modify := range []string{
		`{"set-parameters": [{"param-id": "p1", "values": ["30 days"]}]}`,
		alters("NOPE-01", `"removes": [{"by-item-name": "part"}]`),
	} {
		fw, err := ParseProfile(alteringProfile(modify), docs.resolve)
		require.NoError(t, err, modify)
		require.Equal(t, shape(catalog), shape(fw))
	}

	// A profile selects from what the one it imports made of the catalog,
	// in which the requirements are still the ones of the catalog
	docs["base.json"] = alteringProfile(alters("TEST-XX-01", `"removes": [{"by-name": "recommendation"}]`))
	fw, err := ParseProfile(fmt.Appendf(nil, `{"profile": {
  "uuid": "7c1f6a54-4d0e-4d52-9a57-6d5a6f6f2b33",
  "metadata": {"title": "On Top", "version": "v1", "oscal-version": "1.1.3", "last-modified": "2026-01-15T10:00:00Z"},
  "imports": [{"href": "base.json", "include-controls": [{"with-ids": ["TEST-XX-01"]}]}],
  "modify": %s
}}`, alters("TEST-XX-01", `"adds": [{"position": "starting", "parts": [{"id": "TEST-XX-01_first", "name": "item", "prose": "First."}]}]`)), docs.resolve)
	require.NoError(t, err)
	require.Equal(t, []string{"TEST-XX-01_first: First.", "TEST-XX-01.02: It MUST be done."}, texts(t, fw, "TEST-XX-01"))
}
