// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package oscal

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/policylabs/compliance"
)

// profileOf writes a profile with the imports given, each a JSON object.
func profileOf(imports string) []byte {
	return fmt.Appendf(nil, `{"profile": {
  "uuid": "0b1f6a54-4d0e-4d52-9a57-6d5a6f6f2b22",
  "metadata": {"title": "Test Profile", "version": "v1", "oscal-version": "1.1.3", "last-modified": "2026-01-15T10:00:00Z"},
  "imports": [%s]
}}`, imports)
}

// documents is a resolver of the documents it holds, by href.
type documents map[string][]byte

func (d documents) resolve(href string) (*Import, error) {
	data, ok := d[href]
	if !ok {
		return nil, fmt.Errorf("no document at %q", href)
	}
	return &Import{Data: data, URI: "https://example.com/" + href}, nil
}

// testDocuments returns the test catalog at catalog.json.
func testDocuments(t *testing.T) documents {
	t.Helper()
	data, err := os.ReadFile(testCatalog)
	require.NoError(t, err)
	return documents{"catalog.json": data}
}

// shape flattens a framework to the ids of the requirements of each of
// its controls.
func shape(fw *compliance.Framework) map[string][]string {
	ret := map[string][]string{}
	for _, c := range fw.Controls {
		ids := make([]string, 0, len(c.Requirements))
		for _, r := range c.Requirements {
			ids = append(ids, r.ID)
		}
		ret[c.ID] = ids
	}
	return ret
}

func TestIsProfile(t *testing.T) {
	t.Parallel()
	require.True(t, IsProfile(profileOf(`{"href": "catalog.json"}`)))
	catalog, err := os.ReadFile(testCatalog)
	require.NoError(t, err)
	require.False(t, IsProfile(catalog))
	require.False(t, IsCatalog(profileOf(`{"href": "catalog.json"}`)))
	for _, data := range []string{"", "[]", `{"profile": `, "title: profile"} {
		require.False(t, IsProfile([]byte(data)), data)
	}
}

func TestParseProfile(t *testing.T) {
	t.Parallel()
	docs := testDocuments(t)
	data := profileOf(`{"href": "catalog.json", "include-all": {}}`)
	fw, err := ParseProfile(data, docs.resolve, WithURI("https://example.com/profile.json"))
	require.NoError(t, err)

	// The framework is named after the profile
	require.Equal(t, "test-profile", fw.ID)
	require.Equal(t, "Test Profile", fw.Title)
	require.Equal(t, "v1", fw.Version)
	// Its source is the profile, with the catalog it imports
	sum := sha256.Sum256(data)
	imported := sha256.Sum256(docs["catalog.json"])
	require.Equal(t, &compliance.Definition{
		URI:    "https://example.com/profile.json",
		Format: Format,
		Digest: map[string]string{"sha256": hex.EncodeToString(sum[:])},
		Imports: []*compliance.Definition{{
			URI:    "https://example.com/catalog.json",
			Format: Format,
			Digest: map[string]string{"sha256": hex.EncodeToString(imported[:])},
		}},
	}, fw.Definition)

	// Including it all gives the framework of the catalog
	catalog, err := ParseFile(testCatalog)
	require.NoError(t, err)
	require.Equal(t, shape(catalog), shape(fw))

	// With what its controls point at
	require.Equal(t, catalog.Control("TEST-AC-01").Links, fw.Control("TEST-AC-01").Links)
	require.Equal(t, catalog.References, fw.References)
	require.Len(t, fw.References, 2)
	require.Len(t, fw.Groups, len(catalog.Groups))
}

func TestProfileSelection(t *testing.T) {
	t.Parallel()
	docs := testDocuments(t)
	for _, tc := range []struct {
		name   string
		imp    string
		expect map[string][]string
		groups []string
	}{
		{
			// A control is selected without the controls nested in it:
			// its requirements are then read from its parts.
			name:   "by-id",
			imp:    `{"href": "catalog.json", "include-controls": [{"with-ids": ["TEST-AC-01"]}]}`,
			expect: map[string][]string{"TEST-AC-01": {"TEST-AC-01_smt"}},
			groups: []string{"AC"},
		},
		{
			name: "with-children",
			imp: `{"href": "catalog.json", "include-controls": [
				{"with-ids": ["TEST-AC-01"], "with-child-controls": "yes"}]}`,
			expect: map[string][]string{"TEST-AC-01": {"TEST-AC-01.01", "TEST-AC-01.02"}},
			groups: []string{"AC"},
		},
		{
			// A nested control is selected by itself, next to its parent,
			// and is the requirement it is in the catalog
			name: "parent-and-one-child",
			imp: `{"href": "catalog.json", "include-controls": [
				{"with-ids": ["TEST-AC-01", "mfa-sms"]}]}`,
			expect: map[string][]string{"TEST-AC-01": {"TEST-AC-01.02"}},
			groups: []string{"AC"},
		},
		{
			// Without its parent it takes its place in the group
			name:   "child-alone",
			imp:    `{"href": "catalog.json", "include-controls": [{"with-ids": ["TEST-AC-01.01"]}]}`,
			expect: map[string][]string{"TEST-AC-01.01": {"TEST-AC-01.01.01", "TEST-AC-01.01.02"}},
			groups: []string{"AC"},
		},
		{
			// A group left with no controls goes, the one nested in it stays
			name:   "nested-group",
			imp:    `{"href": "catalog.json", "include-controls": [{"with-ids": ["TEST-AC-02"]}]}`,
			expect: map[string][]string{"TEST-AC-02": {"TEST-AC-02_smt.a", "TEST-AC-02.02"}},
			groups: []string{"AC", "AC-keys"},
		},
		{
			name:   "pattern",
			imp:    `{"href": "catalog.json", "include-controls": [{"matching": [{"pattern": "TEST-XX-*"}]}]}`,
			expect: map[string][]string{"TEST-XX-01": {"TEST-XX-01.01", "TEST-XX-01.02"}, "TEST-XX-02": {}},
			groups: []string{"catalog"},
		},
		{
			name:   "pattern-one-character",
			imp:    `{"href": "catalog.json", "include-controls": [{"matching": [{"pattern": "TEST-??-01"}]}]}`,
			expect: map[string][]string{"TEST-AC-01": {"TEST-AC-01_smt"}, "TEST-XX-01": {"TEST-XX-01.01", "TEST-XX-01.02"}},
			groups: []string{"AC", "catalog"},
		},
		{
			name: "exclude",
			imp: `{"href": "catalog.json", "include-all": {},
				"exclude-controls": [{"with-ids": ["TEST-AC-02", "TEST-XX-02", "mfa-sms"]}]}`,
			expect: map[string][]string{"TEST-AC-01": {"TEST-AC-01.01"}, "TEST-XX-01": {"TEST-XX-01.01", "TEST-XX-01.02"}},
			groups: []string{"AC", "catalog"},
		},
		{
			// Excluding a control alone leaves the ones nested in it,
			// excluding it with its children does not
			name: "exclude-parent",
			imp: `{"href": "catalog.json", "include-all": {},
				"exclude-controls": [{"matching": [{"pattern": "TEST-XX-*"}]}, {"with-ids": ["TEST-AC-01", "TEST-AC-02"]}]}`,
			expect: map[string][]string{"TEST-AC-01.01": {"TEST-AC-01.01.01", "TEST-AC-01.01.02"}, "mfa-sms": {}},
			groups: []string{"AC"},
		},
		{
			name: "exclude-with-children",
			imp: `{"href": "catalog.json", "include-all": {},
				"exclude-controls": [{"matching": [{"pattern": "TEST-XX-*"}]},
					{"with-ids": ["TEST-AC-01"], "with-child-controls": "yes"}]}`,
			expect: map[string][]string{"TEST-AC-02": {"TEST-AC-02_smt.a", "TEST-AC-02.02"}},
			groups: []string{"AC", "AC-keys"},
		},
		{
			// An import that does not say what to include takes it all
			name: "nothing-said",
			imp:  `{"href": "catalog.json", "exclude-controls": [{"matching": [{"pattern": "TEST-AC-*"}, {"pattern": "mfa-*"}]}]}`,
			expect: map[string][]string{
				"TEST-XX-01": {"TEST-XX-01.01", "TEST-XX-01.02"}, "TEST-XX-02": {},
			},
			groups: []string{"catalog"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fw, err := ParseProfile(profileOf(tc.imp), docs.resolve)
			require.NoError(t, err)
			require.Equal(t, tc.expect, shape(fw))
			groups := make([]string, 0, len(fw.Groups))
			for _, g := range fw.Groups {
				groups = append(groups, g.ID)
			}
			require.Equal(t, tc.groups, groups)
		})
	}
}

// Two imports of a catalog are put together: their groups become one and
// a control both select is there once.
func TestProfileImports(t *testing.T) {
	t.Parallel()
	docs := testDocuments(t)
	fw, err := ParseProfile(profileOf(`
		{"href": "catalog.json", "include-controls": [{"with-ids": ["TEST-AC-01", "TEST-XX-01"]}]},
		{"href": "catalog.json", "include-controls": [{"with-ids": ["TEST-AC-01", "TEST-AC-02", "TEST-XX-02"]}]}
	`), docs.resolve)
	require.NoError(t, err)
	ids := make([]string, 0, len(fw.Controls))
	for _, c := range fw.Controls {
		ids = append(ids, c.ID)
	}
	require.Equal(t, []string{"TEST-AC-01", "TEST-AC-02", "TEST-XX-01", "TEST-XX-02"}, ids)
	require.Len(t, fw.Groups, 3)
}

// A profile can import another profile: it selects from what that one
// selected.
func TestProfileOfProfile(t *testing.T) {
	t.Parallel()
	docs := testDocuments(t)
	docs["base.json"] = profileOf(`{"href": "catalog.json", "include-controls": [{"matching": [{"pattern": "TEST-AC-*"}]}]}`)

	fw, err := ParseProfile(profileOf(`{"href": "base.json", "include-all": {}}`), docs.resolve)
	require.NoError(t, err)
	// The pattern matches one of the two controls nested in TEST-AC-01
	require.Equal(t, map[string][]string{
		"TEST-AC-01": {"TEST-AC-01.01"},
		"TEST-AC-02": {"TEST-AC-02_smt.a", "TEST-AC-02.02"},
	}, shape(fw))

	// The source records the profile imported, and what it imports
	require.Equal(t, []string{"https://example.com/base.json", "https://example.com/catalog.json"}, fw.Definition.URIs())
	require.Len(t, fw.Definition.Imports, 1)
	require.Len(t, fw.Definition.Imports[0].Imports, 1)

	// What the base left out cannot be selected
	fw, err = ParseProfile(profileOf(
		`{"href": "base.json", "include-controls": [{"with-ids": ["TEST-AC-02", "TEST-XX-01"]}]}`,
	), docs.resolve)
	require.NoError(t, err)
	require.Equal(t, map[string][]string{"TEST-AC-02": {"TEST-AC-02_smt.a", "TEST-AC-02.02"}}, shape(fw))

	// The imports of a document are fetched with the resolver it came with
	other := documents{"catalog.json": docs["catalog.json"]}
	calls := 0
	resolve := func(href string) (*Import, error) {
		calls++
		if href != "there/base.json" {
			return nil, fmt.Errorf("unexpected import %q", href)
		}
		return &Import{Data: docs["base.json"], Resolver: other.resolve}, nil
	}
	fw, err = ParseProfile(profileOf(`{"href": "there/base.json", "include-all": {}}`), resolve)
	require.NoError(t, err)
	require.Equal(t, 1, calls)
	// An import fetched from nowhere that identifies it has no URI
	require.Empty(t, fw.Definition.Imports[0].URI)
	require.NotEmpty(t, fw.Definition.Imports[0].Digest)
	require.Equal(t, []string{"https://example.com/catalog.json"}, fw.Definition.URIs())

	// Profiles that import each other end
	docs["loop.json"] = profileOf(`{"href": "loop.json", "include-all": {}}`)
	_, err = ParseProfile(docs["loop.json"], docs.resolve)
	require.ErrorIs(t, err, ErrUnsupportedProfile)
}

// An import can name a resource of the back matter, which links to it.
func TestProfileBackMatter(t *testing.T) {
	t.Parallel()
	docs := testDocuments(t)
	profile := func(rlinks string) []byte {
		return fmt.Appendf(nil, `{"profile": {
  "uuid": "0b1f6a54-4d0e-4d52-9a57-6d5a6f6f2b22",
  "metadata": {"title": "Test Profile", "version": "v1", "oscal-version": "1.1.3", "last-modified": "2026-01-15T10:00:00Z"},
  "imports": [{"href": "#84cbf061-eb87-4ec1-8112-1f529232e907", "include-all": {}}],
  "back-matter": {"resources": [{"uuid": "84cbf061-eb87-4ec1-8112-1f529232e907", "rlinks": [%s]}]}
}}`, rlinks)
	}

	// The link to a JSON document is the one followed
	fw, err := ParseProfile(profile(
		`{"href": "catalog.xml", "media-type": "application/oscal.catalog+xml"},
		 {"href": "catalog.json", "media-type": "application/oscal.catalog+json"}`,
	), docs.resolve)
	require.NoError(t, err)
	require.Len(t, fw.Controls, 4)

	// Or the first when none says it is
	_, err = ParseProfile(profile(`{"href": "catalog.json"}`), docs.resolve)
	require.NoError(t, err)

	_, err = ParseProfile(profile(``), docs.resolve)
	require.ErrorIs(t, err, ErrUnsupportedProfile)
	_, err = ParseProfile(profileOf(`{"href": "#no-such-resource", "include-all": {}}`), docs.resolve)
	require.ErrorIs(t, err, ErrNotProfile)
}

func TestProfileErrors(t *testing.T) {
	t.Parallel()
	docs := testDocuments(t)
	docs["other.json"] = []byte(`{"hello": "world"}`)
	all := `{"href": "catalog.json", "include-all": {}}`

	catalog := docs["catalog.json"]
	_, err := ParseProfile(catalog, docs.resolve)
	require.ErrorIs(t, err, ErrNotProfile)
	_, err = ParseProfile(profileOf(``), docs.resolve)
	require.ErrorIs(t, err, ErrNotProfile)
	_, err = ParseProfile(profileOf(`{"include-all": {}}`), docs.resolve)
	require.ErrorIs(t, err, ErrNotProfile)

	// What it imports cannot be fetched, or is something else
	_, err = ParseProfile(profileOf(`{"href": "missing.json"}`), docs.resolve)
	require.ErrorContains(t, err, "no document at")
	_, err = ParseProfile(profileOf(`{"href": "other.json"}`), docs.resolve)
	require.ErrorContains(t, err, "not an OSCAL catalog or profile")
	_, err = ParseProfile(profileOf(all), nil)
	require.ErrorContains(t, err, "no resolver")
	failing := func(string) (*Import, error) { return nil, errors.New("offline") }
	_, err = ParseProfile(profileOf(all), failing)
	require.ErrorContains(t, err, "offline")
	nothing := func(string) (*Import, error) { return nil, nil } //nolint:nilnil // a resolver gone wrong
	_, err = ParseProfile(profileOf(all), nothing)
	require.ErrorContains(t, err, "no document")

	// A profile that selects nothing defines no framework
	_, err = ParseProfile(profileOf(`{"href": "catalog.json", "include-controls": [{"with-ids": ["NOPE"]}]}`), docs.resolve)
	require.Error(t, err)
}
