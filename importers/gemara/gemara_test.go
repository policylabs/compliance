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

	require.Len(t, fw.Groups, 1)
	require.Equal(t, "Access Control", fw.Group("AC").Title)
	require.Equal(t, "Who may do what.", fw.Group("AC").Description)

	require.Len(t, fw.Controls, 2)
	ctl := fw.Control("TEST-AC-01")
	require.Equal(t, "Use MFA", ctl.Title)
	require.Equal(t, "Reduce the risk of account compromise.", ctl.Objective)
	require.Equal(t, "AC", ctl.Group)
	require.False(t, ctl.Retired)

	require.Len(t, ctl.Requirements, 2)
	req := ctl.Requirements[0]
	require.Equal(t, "TEST-AC-01.01", req.ID)
	require.Equal(t, "The system MUST require MFA.", req.Text)
	require.Equal(t, "Turn it on.", req.Recommendation)
	require.Equal(t, []string{"maturity-1", "maturity-2"}, req.Profiles)
	require.False(t, req.Retired)
	require.True(t, ctl.Requirements[1].Retired)

	retired := fw.Control("TEST-AC-02")
	require.True(t, retired.Retired)
	require.Empty(t, retired.Requirements[0].Profiles)

	// The source records the format and the digest of the document
	data, err := os.ReadFile(testCatalog)
	require.NoError(t, err)
	sum := sha256.Sum256(data)
	require.Equal(t, &compliance.Source{
		Format: Format,
		Digest: map[string]string{"sha256": hex.EncodeToString(sum[:])},
	}, fw.Source)
}

func TestParseOptions(t *testing.T) {
	t.Parallel()
	fw, err := ParseFile(
		testCatalog,
		WithURI("https://example.com/test.gemara.yaml"),
		WithLevels([]string{"maturity-1", "maturity-2"}),
	)
	require.NoError(t, err)
	require.Equal(t, "https://example.com/test.gemara.yaml", fw.Source.URI)
	require.Equal(t, [][]string{{"maturity-1", "maturity-2"}}, fw.Levels)

	// The levels make the scope of the second contain the first
	scope, err := fw.Scope("maturity-2")
	require.NoError(t, err)
	require.Equal(t, []string{"maturity-1", "maturity-2"}, scope.Profiles())

	// Levels have to be profiles of the framework
	_, err = ParseFile(testCatalog, WithLevels([]string{"maturity-1", "maturity-9"}))
	require.ErrorIs(t, err, compliance.ErrInvalidFramework)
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
	require.NotEqual(t, fromYAML.Source.Digest, fromJSON.Source.Digest)
	fromJSON.Source.Digest = fromYAML.Source.Digest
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
	require.Equal(t, &compliance.Source{Format: Format}, fw.Source, "no document, no digest")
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
