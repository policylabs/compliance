// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package gemara

import (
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
	// file names. The lexicon, the README and the subdirectory are not
	// parts of the catalog.
	require.Len(t, fw.Groups, 2)
	require.Equal(t, []string{"TEST-AC-01", "TEST-BR-01"}, controlIDs(fw))
	require.Equal(t, "Build and Release", fw.Group("BR").Title)

	req, ctl := fw.Requirement("TEST-BR-01.01")
	require.NotNil(t, req)
	require.Equal(t, "TEST-BR-01", ctl.ID)

	require.Equal(t, &compliance.Definition{Format: Format}, fw.Definition, "several documents, no digest")
	require.Equal(t, [][]string{{"maturity-1", "maturity-2"}}, fw.Levels)

	// ParseFile reads a directory too
	viaFile, err := ParseFile(testSplit, WithLevels([]string{"maturity-1", "maturity-2"}))
	require.NoError(t, err)
	require.Equal(t, fw, viaFile)
}

func TestParseDirErrors(t *testing.T) {
	t.Parallel()
	_, err := ParseDir("testdata/missing")
	require.ErrorIs(t, err, os.ErrNotExist)

	empty := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(empty, "notes.txt"), []byte("nothing"), 0o600))
	_, err = ParseDir(empty)
	require.ErrorIs(t, err, ErrNotControlCatalog)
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
	})

	t.Run("metadata-repeated", func(t *testing.T) {
		t.Parallel()
		fw, err := ParseParts([][]byte{metadata, ac, metadata})
		require.NoError(t, err)
		require.Len(t, fw.Profiles, 2, "the metadata is taken once")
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
