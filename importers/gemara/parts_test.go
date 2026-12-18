// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package gemara

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/policylabs/compliance"
)

const testSplit = "testdata/split"

func controlIDs(fw *compliance.Framework) []string {
	ids := make([]string, 0, len(fw.Controls))
	for _, c := range fw.Controls {
		ids = append(ids, c.ID)
	}
	return ids
}

// partOf returns the definition of a file of the split catalog as a part.
func partOf(t *testing.T, name, uri string) *compliance.Definition {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(testSplit, name))
	require.NoError(t, err)
	sum := sha256.Sum256(data)
	return &compliance.Definition{
		URI: uri, Format: Format, Digest: map[string]string{"sha256": hex.EncodeToString(sum[:])},
	}
}

func TestParseDir(t *testing.T) {
	t.Parallel()
	fw, err := ParseDir(testSplit, WithLevels([]string{"maturity-1", "maturity-2"}))
	require.NoError(t, err)

	// The identity is that of the part with the metadata, which is not
	// the first file read
	require.Equal(t, "test-framework", fw.ID)
	require.Equal(t, "Test Framework", fw.Title)
	require.Equal(t, "v2026.01", fw.Version)
	require.Len(t, fw.Profiles, 2)

	// Groups and controls come from every part, in the order of the
	// file names. The lexicon, the lists of terms and of words, the README
	// and the subdirectory are not parts of the catalog.
	require.Len(t, fw.Classes, 2)
	require.Equal(t, []string{"TEST-AC-01", "TEST-BR-01"}, controlIDs(fw))
	require.Equal(t, "Build and Release", fw.Class("BR").Title)

	req, ctl := fw.Item("TEST-BR-01.01")
	require.NotNil(t, req)
	require.Equal(t, "TEST-BR-01", ctl.ID)

	// Several documents: no digest of its own, and each file read is
	// recorded with its digest, in the order of the names. A path
	// identifies nothing, so they have no URI.
	require.Equal(t, &compliance.Definition{
		Format: Format,
		Imports: []*compliance.Definition{
			partOf(t, "TEST-AC.yaml", ""), partOf(t, "TEST-BR.yml", ""), partOf(t, "metadata.yaml", ""),
		},
	}, fw.Definition)
	require.Empty(t, fw.Definition.URIs())
	require.Equal(t, [][]string{{"maturity-1", "maturity-2"}}, fw.Levels)

	// ParseFile reads a directory too
	viaFile, err := ParseFile(testSplit, WithLevels([]string{"maturity-1", "maturity-2"}))
	require.NoError(t, err)
	require.Equal(t, fw, viaFile)
}

// The files of a directory that is published are located under it.
func TestParseDirURI(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		uri  string
		base string
	}{
		{"with-a-slash", "https://example.com/fw/", "https://example.com/fw/"},
		{"without-a-slash", "https://example.com/fw", "https://example.com/fw/"},
		{"with-a-query", "https://example.com/fw?ref=v1", "https://example.com/fw/"},
		{"not-a-location", "urn:example:fw", ""},
		{"not-a-url", "fw", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fw, err := ParseDir(testSplit, WithURI(tc.uri))
			require.NoError(t, err)
			require.Equal(t, tc.uri, fw.Definition.URI)
			require.Empty(t, fw.Definition.Digest)

			names := []string{"TEST-AC.yaml", "TEST-BR.yml", "metadata.yaml"}
			expect := make([]*compliance.Definition, 0, len(names))
			uris := []string{tc.uri}
			for _, name := range names {
				uri := ""
				if tc.base != "" {
					uri = tc.base + name
					if tc.name == "with-a-query" {
						uri += "?ref=v1"
					}
					uris = append(uris, uri)
				}
				expect = append(expect, partOf(t, name, uri))
			}
			require.Equal(t, expect, fw.Definition.Imports)
			// What is said of a part is said of the framework
			require.Equal(t, uris, fw.Definition.URIs())
		})
	}
}

func TestParseDirErrors(t *testing.T) {
	t.Parallel()
	_, err := ParseDir("testdata/missing")
	require.ErrorIs(t, err, os.ErrNotExist)

	empty := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(empty, "notes.txt"), []byte("nothing"), 0o600))
	_, err = ParseDir(empty)
	require.ErrorIs(t, err, ErrNotControlCatalog)

	// A directory with nothing but lists has no catalog
	lists := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(lists, "terms.yaml"), []byte("- term: one\n"), 0o600))
	_, err = ParseDir(lists)
	require.ErrorIs(t, err, ErrNotControlCatalog)

	// A file that cannot be read as YAML is not passed over: it may be a
	// part of the catalog, and the controls in it would go missing
	broken := t.TempDir()
	for name, data := range map[string]string{
		"metadata.yaml": "title: Test\nmetadata:\n  id: test\n  type: ControlCatalog\n",
		"controls.yaml": "controls:\n  - id: [unclosed\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(broken, name), []byte(data), 0o600))
	}
	_, err = ParseDir(broken)
	require.ErrorIs(t, err, ErrNotControlCatalog)
	require.ErrorContains(t, err, "controls.yaml")
}

func TestParseParts(t *testing.T) {
	t.Parallel()
	read := func(t *testing.T, name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(testSplit, name))
		require.NoError(t, err)
		return data
	}
	metadata := read(t, "metadata.yaml")
	ac := read(t, "TEST-AC.yaml")
	br := read(t, "TEST-BR.yml")

	t.Run("order-of-the-parts", func(t *testing.T) {
		t.Parallel()
		fw, err := ParseParts([][]byte{br, nil, []byte("  \n"), ac, metadata})
		require.NoError(t, err)
		require.Equal(t, "test-framework", fw.ID)
		require.Equal(t, []string{"TEST-BR-01", "TEST-AC-01"}, controlIDs(fw))

		// The parts are recorded in the order given, with no location
		require.Empty(t, fw.Definition.Digest)
		require.Equal(t, []*compliance.Definition{
			partOf(t, "TEST-BR.yml", ""), partOf(t, "TEST-AC.yaml", ""), partOf(t, "metadata.yaml", ""),
		}, fw.Definition.Imports)
	})

	t.Run("one-part-is-a-document", func(t *testing.T) {
		t.Parallel()
		whole, err := os.ReadFile(testCatalog)
		require.NoError(t, err)
		fw, err := ParseParts([][]byte{nil, whole})
		require.NoError(t, err)
		expect, err := Parse(whole)
		require.NoError(t, err)
		require.Equal(t, expect, fw)
		require.NotEmpty(t, fw.Definition.Digest)
		require.Empty(t, fw.Definition.Imports)
	})

	t.Run("metadata-repeated", func(t *testing.T) {
		t.Parallel()
		fw, err := ParseParts([][]byte{metadata, ac, metadata})
		require.NoError(t, err)
		require.Len(t, fw.Profiles, 2, "the metadata is taken once")
		require.Len(t, fw.Definition.Imports, 2, "and recorded once")
	})

	for _, tc := range []struct {
		name   string
		parts  [][]byte
		expect error
		say    string
	}{
		{"nothing", nil, ErrNotControlCatalog, "empty"},
		{"only-empty-parts", [][]byte{nil, []byte(" ")}, ErrNotControlCatalog, "empty"},
		{"no-metadata", [][]byte{ac, br}, ErrNotControlCatalog, "no part carries the metadata"},
		{"unreadable-part", [][]byte{metadata, []byte("\t{[")}, ErrNotControlCatalog, "reading part 2"},
		{
			"part-of-another-catalog",
			[][]byte{metadata, []byte("metadata:\n  id: another\n  type: ControlCatalog\n")},
			ErrNotControlCatalog, `part 2 is of catalog "another"`,
		},
		{
			"another-artifact",
			[][]byte{[]byte("metadata:\n  id: words\n  type: Lexicon\n"), ac},
			ErrNotControlCatalog, "gemara Lexicon",
		},
		{"control-defined-twice", [][]byte{metadata, ac, ac}, compliance.ErrInvalidFramework, "more than once"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fw, err := ParseParts(tc.parts)
			require.ErrorIs(t, err, tc.expect)
			require.ErrorContains(t, err, tc.say)
			require.Nil(t, fw)
		})
	}
}
