// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package gemara

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	gogemara "github.com/gemaraproj/go-gemara"
	"github.com/stretchr/testify/require"

	"github.com/policylabs/compliance"
)

const testCatalog = "testdata/catalog.gemara.yaml"

func TestParseFile(t *testing.T) {
	t.Parallel()
	fw, err := ParseFile(testCatalog)
	require.NoError(t, err)

	require.Equal(t, "test-framework", fw.ID)
	require.Equal(t, "Test Framework", fw.Title, "block scalars are trimmed")
	require.Equal(t, "v2026.01", fw.Version)
	require.Equal(t, "A framework to test the importer with.", fw.Description)

	// The applicability groups are the profiles
	require.Len(t, fw.Profiles, 2)
	require.Equal(t, "Maturity Level 2", fw.Profile("maturity-2").Title)
	require.Equal(t, "for any project", fw.Profile("maturity-1").Description)
	require.Empty(t, fw.Levels, "a gemara document declares no levels")

	require.Len(t, fw.Classes, 1)
	require.Equal(t, "Access Control", fw.Class("AC").Title)
	require.Equal(t, "Who may do what.", fw.Class("AC").Description)

	require.Len(t, fw.Controls, 2)
	ctl := fw.Control("TEST-AC-01")
	require.Equal(t, "Use MFA", ctl.Title)
	require.Equal(t, "Reduce the risk of account compromise.", ctl.Objective)
	require.Equal(t, "AC", ctl.Class)
	require.False(t, ctl.Retired)

	require.Len(t, ctl.Items, 2)
	req := ctl.Items[0]
	require.Equal(t, "TEST-AC-01.01", req.ID)
	require.Equal(t, "The system MUST require MFA.", req.Text)
	require.Equal(t, "Turn it on.", req.Recommendation)
	require.Equal(t, []string{"maturity-1", "maturity-2"}, req.Profiles)
	require.False(t, req.Retired)
	require.True(t, ctl.Items[1].Retired)

	retired := fw.Control("TEST-AC-02")
	require.True(t, retired.Retired)
	require.Empty(t, retired.Items[0].Profiles)

	// What replaced what was retired
	require.Equal(t, "TEST-AC-01", retired.ReplacedBy)
	require.Equal(t, "TEST-AC-01.01", ctl.Items[1].ReplacedBy)
	require.Empty(t, ctl.ReplacedBy)
	require.Empty(t, req.ReplacedBy)

	// The mapping references are the references of the framework, and
	// the guidelines and the threats of a control its mappings to them
	require.Equal(t, []*compliance.Reference{
		{
			ID: "GUIDE", Title: "A Guide", Version: "2024", URL: "https://example.com/guide",
			Description: "A document the controls are mapped to.",
		},
		{ID: "THREATS", Title: "Threat Catalog", Version: "v1"},
	}, fw.References)
	require.Equal(t, "A Guide", fw.Reference("GUIDE").Title)
	require.Nil(t, fw.Reference("NOPE"))
	require.Equal(t, []*compliance.Mapping{
		{Reference: "GUIDE", Entries: []string{"G-1", "G-2"}, Remarks: "The guide asks for the same."},
		{Reference: "THREATS", Entries: []string{"T-9"}},
	}, ctl.Mappings)
	require.Empty(t, retired.Mappings)

	// The source records the format and the digest of the document
	data, err := os.ReadFile(testCatalog)
	require.NoError(t, err)
	sum := sha256.Sum256(data)
	require.Equal(t, &compliance.Definition{
		Format: Format,
		Digest: map[string]string{"sha256": hex.EncodeToString(sum[:])},
	}, fw.Definition)
}

func TestParseOptions(t *testing.T) {
	t.Parallel()
	fw, err := ParseFile(
		testCatalog,
		WithURI("https://example.com/test.gemara.yaml"),
		WithLevels([]string{"maturity-1", "maturity-2"}),
	)
	require.NoError(t, err)
	require.Equal(t, "https://example.com/test.gemara.yaml", fw.Definition.URI)
	require.Equal(t, [][]string{{"maturity-1", "maturity-2"}}, fw.Levels)

	// The levels make the scope of the second contain the first
	scope, err := fw.Scope("maturity-2")
	require.NoError(t, err)
	require.Equal(t, []string{"maturity-1", "maturity-2"}, scope.Profiles())

	// Levels have to be profiles of the framework
	_, err = ParseFile(testCatalog, WithLevels([]string{"maturity-1", "maturity-9"}))
	require.ErrorIs(t, err, compliance.ErrInvalidFramework)
}

// An assessment that declares a document the catalog extends is about the
// framework, and one that declares a document the catalog only refers to
// is not.
func TestExtends(t *testing.T) {
	t.Parallel()
	const (
		uri   = "https://example.com/test.gemara.yaml"
		guide = "https://example.com/guide"
	)
	data, err := os.ReadFile(testCatalog)
	require.NoError(t, err)

	assessment := &compliance.Assessment{}
	assessment.Framework.ID = "GUIDE"
	assessment.Framework.URI = guide
	assessment.Control.ID = "TEST-AC-01"

	// The guide is only a reference here
	fw, err := Parse(data, WithURI(uri))
	require.NoError(t, err)
	require.Equal(t, []string{uri}, fw.Definition.URIs())
	require.Nil(t, compliance.NewMatcher(fw).Match(assessment))

	// One with no URL and one that is no reference are left out
	extends := []byte("extends:\n  - reference-id: THREATS\n  - reference-id: GUIDE\n  - reference-id: acme/other@v1\n")
	whole, err := Parse(append(append([]byte{}, data...), extends...), WithURI(uri))
	require.NoError(t, err)
	inParts, err := ParseParts([][]byte{data, extends}, WithURI(uri))
	require.NoError(t, err)

	for _, fw := range []*compliance.Framework{whole, inParts} {
		require.Equal(t, []string{uri, guide}, fw.Definition.URIs())
		match := compliance.NewMatcher(fw).Match(assessment)
		require.NotNil(t, match)
		require.Equal(t, compliance.ByDefinition, match.By)
		require.Equal(t, "TEST-AC-01", match.Control.ID)

		// It is kept when the framework is written back. The parts it
		// was read from are not: what is written is one document.
		back, err := FromCatalog(ToCatalog(fw))
		require.NoError(t, err)
		imports := fw.Definition.Imports
		require.Equal(t, imports[len(imports)-1:], back.Definition.Imports)
	}
}

// A catalog written as JSON reads the same as its YAML.
func TestParseJSON(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(testCatalog)
	require.NoError(t, err)
	catalog, err := gogemara.Decode[gogemara.ControlCatalog](data)
	require.NoError(t, err)
	asJSON, err := json.Marshal(catalog)
	require.NoError(t, err)

	fromYAML, err := Parse(data)
	require.NoError(t, err)
	fromJSON, err := Parse(asJSON)
	require.NoError(t, err)

	// Only the digests differ: they are of two documents
	require.NotEqual(t, fromYAML.Definition.Digest, fromJSON.Definition.Digest)
	fromJSON.Definition.Digest = fromYAML.Definition.Digest
	require.Equal(t, fromYAML, fromJSON)
}

func TestFromCatalog(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(testCatalog)
	require.NoError(t, err)
	catalog, err := gogemara.Decode[gogemara.ControlCatalog](data)
	require.NoError(t, err)

	fw, err := FromCatalog(catalog)
	require.NoError(t, err)
	require.Len(t, fw.Controls, 2)
	require.Equal(t, &compliance.Definition{Format: Format}, fw.Definition, "no document, no digest")
}

func TestParseErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		data   string
		expect error
	}{
		{"empty", "  \n", ErrNotControlCatalog},
		{"not-yaml", "\t{[", ErrNotControlCatalog},
		{"no-type", "title: Something\n", ErrNotControlCatalog},
		{"other-artifact", "title: T\nmetadata:\n  id: x\n  type: GuidanceCatalog\n", ErrNotControlCatalog},
		{"oscal", `{"catalog": {"uuid": "x"}}`, ErrNotControlCatalog},
		{
			"does-not-hold-together",
			"title: T\nmetadata:\n  id: x\n  type: ControlCatalog\ncontrols:\n  - id: A\n    group: missing\n",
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

	_, err := FromCatalog(nil)
	require.ErrorIs(t, err, ErrNotControlCatalog)

	_, err = ParseFile("testdata/missing.yaml")
	require.ErrorIs(t, err, os.ErrNotExist)
}
