// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package oscal

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/policylabs/compliance"
)

const testCatalog = "testdata/catalog.oscal.json"

func TestParseFile(t *testing.T) {
	t.Parallel()
	fw, err := ParseFile(testCatalog, WithURI("https://example.com/test.oscal.json"))
	require.NoError(t, err)

	// The id comes from the title, not from the uuid
	require.Equal(t, "test-framework-oscal", fw.ID)
	require.Equal(t, "Test Framework (OSCAL)", fw.Title)
	require.Equal(t, "v2026.01", fw.Version)
	require.Empty(t, fw.Profiles, "OSCAL catalogs have no profiles")
	require.Empty(t, fw.Levels)

	data, err := os.ReadFile(testCatalog)
	require.NoError(t, err)
	sum := sha256.Sum256(data)
	require.Equal(t, &compliance.Definition{
		URI:    "https://example.com/test.oscal.json",
		Format: Format,
		Digest: map[string]string{"sha256": hex.EncodeToString(sum[:])},
	}, fw.Definition)

	// A nested group is a class of its own that names the one it is in,
	// and the controls outside any group get one
	ids := make([]string, 0, len(fw.Classes))
	for _, g := range fw.Classes {
		ids = append(ids, g.ID)
	}
	require.Equal(t, []string{"AC", "AC-keys", "catalog"}, ids)
	require.Equal(t, "family", fw.Class("AC").Description)
	require.Empty(t, fw.Class("AC").Parent)
	require.Equal(t, "AC", fw.Class("AC-keys").Parent)
	require.Equal(t, []*compliance.Class{fw.Class("AC"), fw.Class("AC-keys")}, fw.ClassPath("AC-keys"))
	require.Equal(t, "Test Framework (OSCAL)", fw.Class("catalog").Title)

	require.Len(t, fw.Controls, 4)
}

// Controls nested in a control are its items.
func TestNestedControls(t *testing.T) {
	t.Parallel()
	fw, err := ParseFile(testCatalog)
	require.NoError(t, err)

	ctl := fw.Control("TEST-AC-01")
	require.Equal(t, "Use MFA", ctl.Title)
	require.Equal(t, "AC", ctl.Class)
	require.Equal(t, "Reduce the risk of account compromise.", ctl.Objective)
	require.Equal(t, []*compliance.Item{
		{ID: "TEST-AC-01.01", Text: "The system MUST require MFA.", Recommendation: "Turn it on."},
		// An id that is not the control's is numbered, and with no
		// statement the title is the text
		{ID: "TEST-AC-01.02", Text: "The system MUST NOT accept SMS."},
	}, ctl.Items)
}

// With no controls nested, the parts with prose are the items.
func TestParts(t *testing.T) {
	t.Parallel()
	fw, err := ParseFile(testCatalog)
	require.NoError(t, err)

	ctl := fw.Control("TEST-AC-02")
	require.Equal(t, "AC-keys", ctl.Class)
	require.Equal(t, "Keys do not live forever.", ctl.Objective, "the first objective stands")
	require.Equal(t, []*compliance.Item{
		{ID: "TEST-AC-02_smt.a", Text: "Keys MUST expire.", Recommendation: "A year at most."},
		{ID: "TEST-AC-02.02", Text: "Keys MUST be rotated."},
	}, ctl.Items)

	ctl = fw.Control("TEST-XX-01")
	require.Equal(t, "catalog", ctl.Class)
	require.Empty(t, ctl.Objective)
	require.Equal(t, []*compliance.Item{
		// A recommendation with no item before it is one
		{ID: "TEST-XX-01.01", Text: "Nothing before it to attach to."},
		{ID: "TEST-XX-01.02", Text: "It MUST be done."},
	}, ctl.Items)

	require.Empty(t, fw.Control("TEST-XX-02").Items)
}

// A catalog of any 1.x version reads the same: what the document says its
// version is does not matter, nor do fields the types do not know.
// The links of a control are kept, with the resources of the back matter
// they point at as the references of the framework.
func TestLinksAndReferences(t *testing.T) {
	t.Parallel()
	fw, err := ParseFile(testCatalog)
	require.NoError(t, err)

	require.Equal(t, []*compliance.Link{
		{Rel: "reference", Href: "#3b8b0c1e-6f0a-4f4e-8a57-0d5a6f6f2c33", Text: "The guide"},
		{Rel: "related", Href: "https://example.com/mfa"},
	}, fw.Control("TEST-AC-01").Links)
	require.Empty(t, fw.Control("TEST-AC-02").Links)

	// A reference is at the first link of its resource
	require.Equal(t, []*compliance.Reference{
		{
			ID: "3b8b0c1e-6f0a-4f4e-8a57-0d5a6f6f2c33", Title: "A Guide", URL: "https://example.com/guide",
			Description: "A document the controls point at.",
		},
		{ID: "4c9c1d2f-7a1b-4a5f-9b68-1e6b7a7a3d44", Title: "Nowhere"},
	}, fw.References)
}

// The guidance of a control with controls nested is its guidance. In one
// with none, a part of guidance is an item as any other part.
func TestGuidance(t *testing.T) {
	t.Parallel()
	fw, err := Parse([]byte(`{"catalog": {
  "uuid": "5a9a0d0c-8f0e-4e4b-9a57-0d5a6f6f2b11",
  "metadata": {"title": "Guided", "version": "v1", "oscal-version": "1.1.3", "last-modified": "2026-01-15T10:00:00Z"},
  "controls": [
    {"id": "G-01", "title": "With nested",
     "parts": [
       {"name": "statement", "prose": "Do things."},
       {"name": "overview", "prose": " What it is about. "},
       {"name": "guidance", "prose": "How it is meant."}
     ],
     "controls": [{"id": "G-01.01", "title": "Do the first thing"}]},
    {"id": "G-02", "title": "With none",
     "parts": [{"name": "statement", "prose": "Do it."}, {"name": "guidance", "prose": "Carefully."}]}
  ]
}}`))
	require.NoError(t, err)
	require.Equal(t, "What it is about.\n\nHow it is meant.", fw.Control("G-01").Guidance)
	require.Equal(t, "Do things.", fw.Control("G-01").Objective)
	require.Empty(t, fw.Control("G-02").Guidance)
	require.Len(t, fw.Control("G-02").Items, 2)
}

func TestOSCALVersions(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(testCatalog)
	require.NoError(t, err)
	expect, err := Parse(data)
	require.NoError(t, err)

	for _, version := range []string{"1.0.0", "1.0.4", "1.1.2", "1.2.3", "1.9.0"} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			var doc map[string]map[string]any
			require.NoError(t, json.Unmarshal(data, &doc))
			metadata, ok := doc["catalog"]["metadata"].(map[string]any)
			require.True(t, ok)
			metadata["oscal-version"] = version
			metadata["field-of-a-later-version"] = map[string]any{"any": "thing"}
			doc["catalog"]["section-of-a-later-version"] = []any{1, 2}
			changed, err := json.Marshal(doc)
			require.NoError(t, err)

			fw, err := Parse(changed)
			require.NoError(t, err)
			fw.Definition.Digest = expect.Definition.Digest
			require.Equal(t, expect, fw)
		})
	}
}

func TestIsCatalog(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(testCatalog)
	require.NoError(t, err)
	require.True(t, IsCatalog(data))
	require.True(t, IsCatalog([]byte("\n  {\"catalog\": {}}")))

	for name, data := range map[string]string{
		"empty":          "",
		"yaml":           "catalog:\n  uuid: x\n",
		"array":          `[{"catalog": {}}]`,
		"profile":        `{"profile": {"uuid": "x"}}`,
		"gemara-as-json": `{"title": "T", "metadata": {"type": "ControlCatalog"}}`,
		"broken":         `{"catalog": `,
	} {
		require.False(t, IsCatalog([]byte(data)), name)
	}
}

func TestParseErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		data   string
		expect error
	}{
		{"empty", "", ErrNotCatalog},
		{"profile", `{"profile": {"uuid": "x"}}`, ErrNotCatalog},
		{"null-catalog", `{"catalog": null}`, ErrNotCatalog},
		{"catalog-not-an-object", `{"catalog": "x"}`, ErrNotCatalog},
		{"date-not-a-date", `{"catalog": {"metadata": {"last-modified": "yesterday"}}}`, ErrNotCatalog},
		{
			"control-defined-twice",
			`{"catalog": {"controls": [{"id": "A"}, {"id": "A"}]}}`,
			compliance.ErrInvalidFramework,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fw, err := Parse([]byte(tc.data))
			require.ErrorIs(t, err, tc.expect)
			require.Nil(t, fw)
		})
	}

	_, err := ParseFile("testdata/missing.json")
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestSlugify(t *testing.T) {
	t.Parallel()
	for title, expect := range map[string]string{
		"Open Source Project Security Baseline": "open-source-project-security-baseline",
		"  NIST SP 800-53 (Rev. 5)  ":           "nist-sp-800-53-rev-5",
		"":                                      "framework",
		"¡¿?!":                                  "framework",
	} {
		require.Equal(t, expect, slugify(title), title)
	}
}
