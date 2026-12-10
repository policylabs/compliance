// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package compliance

import (
	"testing"

	"github.com/stretchr/testify/require"
)

const matchURI = "https://example.com/osps.gemara.yaml"

// matchFramework is a framework read from matchURI.
func matchFramework() *Framework {
	return &Framework{
		ID:         "osps-baseline",
		Definition: &Definition{URI: matchURI},
		Controls: []*Control{
			{
				ID: "OSPS-AC-03",
				Requirements: []*Requirement{
					{ID: "OSPS-AC-03.01"},
					{ID: "OSPS-AC-03.02"},
				},
			},
			{ID: "OSPS-BR-01", Requirements: []*Requirement{{ID: "OSPS-BR-01.01"}}},
			{ID: "SLSA-BUILD-LEVEL_3"},
			// Ids of a framework that does not write them the usual way
			{ID: "07", Requirements: []*Requirement{{ID: "REQ_SEVEN"}}},
		},
	}
}

func assessmentOf(uri, framework, class, id, item string) *Assessment {
	return &Assessment{
		Framework: FrameworkRef{ID: framework, URI: uri},
		Control:   ControlRef{Class: class, ID: id, Item: item},
	}
}

func TestMatch(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		aliases     []string
		assessments *Assessment
		// The control and requirement matched, empty for none
		control, requirement string
		by                   MatchBy
	}{
		// By definition
		{
			"definition", nil, assessmentOf(matchURI, "OSPS", "AC", "03", ""),
			"OSPS-AC-03", "", ByDefinition,
		},
		{
			"definition-item", nil, assessmentOf(matchURI, "OSPS", "AC", "03", "02"),
			"OSPS-AC-03", "OSPS-AC-03.02", ByDefinition,
		},
		{
			// The author's id for the framework is not the one in the
			// ids of the controls: the shorter forms find it
			"definition-other-id", nil, assessmentOf(matchURI, "baseline", "OSPS-AC", "03", "01"),
			"OSPS-AC-03", "OSPS-AC-03.01", ByDefinition,
		},
		{
			"definition-id-alone", nil, assessmentOf(matchURI, "baseline", "", "07", ""),
			"07", "", ByDefinition,
		},
		{
			"definition-of-another-framework",
			[]string{"OSPS"},
			assessmentOf("https://example.com/another.yaml", "OSPS", "AC", "03", ""),
			"", "", "",
		},

		// By alias
		{
			"alias",
			[]string{"baseline"},
			assessmentOf("", "baseline", "OSPS-AC", "03", ""),
			"OSPS-AC-03", "", ByAlias,
		},
		{
			"alias-any-case",
			[]string{"Baseline"},
			assessmentOf("", "BASELINE", "", "osps_ac_03", "01"),
			"OSPS-AC-03", "OSPS-AC-03.01", ByAlias,
		},
		{
			"own-id-is-an-alias", nil, assessmentOf("", "OSPS_Baseline", "", "07", ""),
			"07", "", ByAlias,
		},

		// By label
		{
			"label", nil, assessmentOf("", "OSPS", "AC", "03", ""),
			"OSPS-AC-03", "", ByLabel,
		},
		{
			"label-item", nil, assessmentOf("", "OSPS", "AC", "03", "01"),
			"OSPS-AC-03", "OSPS-AC-03.01", ByLabel,
		},
		{
			"label-any-case-and-underscores", nil, assessmentOf("", "osps", "ac", "03", ""),
			"OSPS-AC-03", "", ByLabel,
		},
		{
			"label-slsa", nil, assessmentOf("", "SLSA", "BUILD", "LEVEL_3", ""),
			"SLSA-BUILD-LEVEL_3", "", ByLabel,
		},
		{
			// The whole label in the id, as summary attestations write
			"label-in-the-id", nil, assessmentOf("", "", "", "OSPS_AC_03", ""),
			"OSPS-AC-03", "", ByLabel,
		},
		{
			"label-no-framework", nil, assessmentOf("", "", "OSPS-BR", "01", ""),
			"OSPS-BR-01", "", ByLabel,
		},
		{
			// An id alone does not tie an assessment to a framework
			"label-shorter-forms-not-tried", nil, assessmentOf("", "other", "", "07", ""),
			"", "", "",
		},
		{
			"label-framework-with-no-uri-declared-elsewhere", nil,
			assessmentOf("", "other", "OSPS-AC", "03", ""),
			"", "", "",
		},

		// Requirements named whole
		{
			"requirement-in-the-id", nil, assessmentOf("", "OSPS", "AC", "03.01", ""),
			"OSPS-AC-03", "OSPS-AC-03.01", ByLabel,
		},
		{
			"requirement-id-unlike-its-control", nil, assessmentOf(matchURI, "x", "", "req-seven", ""),
			"07", "REQ_SEVEN", ByDefinition,
		},

		// Nothing to match
		{"unknown-control", nil, assessmentOf(matchURI, "OSPS", "AC", "99", ""), "", "", ""},
		{"unknown-item", nil, assessmentOf(matchURI, "OSPS", "AC", "03", "09"), "", "", ""},
		{"item-of-nothing", nil, assessmentOf(matchURI, "OSPS", "AC", "", "01"), "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			match := NewMatcher(matchFramework(), tc.aliases...).Match(tc.assessments)
			if tc.control == "" {
				require.Nil(t, match)
				return
			}
			require.NotNil(t, match)
			require.Equal(t, tc.control, match.Control.ID)
			if tc.requirement == "" {
				require.Nil(t, match.Requirement)
			} else {
				require.Equal(t, tc.requirement, match.Requirement.ID)
			}
			require.Equal(t, tc.by, match.By)
		})
	}

	require.Nil(t, NewMatcher(matchFramework()).Match(nil))
}

// An assessment that declares the definition of a document the framework
// imports is about the framework: the controls of a catalog are the same
// ones in a profile of it.
func TestMatchImports(t *testing.T) {
	t.Parallel()
	const (
		profileURI = "https://example.com/profile.json"
		baseURI    = "https://example.com/base.json"
	)
	fw := matchFramework()
	fw.Definition = &Definition{
		URI: profileURI,
		Imports: []*Definition{
			{URI: baseURI, Imports: []*Definition{{URI: matchURI}, {}}},
			{URI: matchURI},
		},
	}
	require.Equal(t, []string{profileURI, baseURI, matchURI}, fw.Definition.URIs())

	for _, uri := range fw.Definition.URIs() {
		match := NewMatcher(fw).Match(assessmentOf(uri, "baseline", "", "07", ""))
		require.NotNil(t, match, uri)
		require.Equal(t, ByDefinition, match.By)
	}

	// Another definition is still another framework
	require.Nil(t, NewMatcher(fw).Match(assessmentOf("https://example.com/other.json", "OSPS", "AC", "03", "")))

	// A control the profile did not select is not of the framework
	require.Nil(t, NewMatcher(fw).Match(assessmentOf(matchURI, "OSPS", "AC", "99", "")))

	// A framework with no URI of its own is told by those it imports
	fw.Definition.URI = ""
	match := NewMatcher(fw).Match(assessmentOf(matchURI, "baseline", "", "07", ""))
	require.NotNil(t, match)
	require.Equal(t, ByDefinition, match.By)
	require.Nil(t, NewMatcher(fw).Match(assessmentOf(profileURI, "OSPS", "AC", "03", "")))

	var none *Definition
	require.Empty(t, none.URIs())
}

// A framework that was not read from a URI cannot be told by its
// definition: an assessment that declares one is matched by the other means.
func TestMatchFrameworkWithNoURI(t *testing.T) {
	t.Parallel()
	for _, source := range []*Definition{nil, {}} {
		fw := matchFramework()
		fw.Definition = source

		match := NewMatcher(fw).Match(assessmentOf(matchURI, "OSPS", "AC", "03", "01"))
		require.NotNil(t, match)
		require.Equal(t, ByLabel, match.By)

		match = NewMatcher(fw, "baseline").Match(assessmentOf(matchURI, "baseline", "", "07", ""))
		require.NotNil(t, match)
		require.Equal(t, ByAlias, match.By)

		require.Nil(t, NewMatcher(fw).Match(assessmentOf(matchURI, "baseline", "", "07", "")))
	}
}
