// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package compliance

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// scopeFramework has three levels, a profile that is not a level and one
// control with a requirement for each case.
func scopeFramework() *Framework {
	return &Framework{
		Profiles: []*Profile{
			{ID: "maturity-1"}, {ID: "maturity-2"}, {ID: "maturity-3"}, {ID: "regulated"},
		},
		Levels: [][]string{{"maturity-1", "maturity-2", "maturity-3"}},
		Controls: []*Control{
			{
				ID: "C-01",
				Requirements: []*Requirement{
					{ID: "C-01.01", Profiles: []string{"maturity-1"}},
					{ID: "C-01.02", Profiles: []string{"maturity-2"}},
					{ID: "C-01.03", Profiles: []string{"maturity-3"}},
					{ID: "C-01.04", Profiles: []string{"regulated"}},
					{ID: "C-01.05"},
					{ID: "C-01.06", Retired: true},
					{ID: "C-01.07", Profiles: []string{"maturity-1", "regulated"}},
				},
			},
			{
				ID: "C-02", Retired: true,
				Requirements: []*Requirement{{ID: "C-02.01"}},
			},
		},
	}
}

func TestScope(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		profile  string
		profiles []string
		applies  []string
	}{
		{"", nil, []string{"C-01.01", "C-01.02", "C-01.03", "C-01.04", "C-01.05", "C-01.07"}},
		{"maturity-1", []string{"maturity-1"}, []string{"C-01.01", "C-01.05", "C-01.07"}},
		{"maturity-2", []string{"maturity-1", "maturity-2"}, []string{"C-01.01", "C-01.02", "C-01.05", "C-01.07"}},
		{
			"maturity-3",
			[]string{"maturity-1", "maturity-2", "maturity-3"},
			[]string{"C-01.01", "C-01.02", "C-01.03", "C-01.05", "C-01.07"},
		},
		// A profile that is not a level contains no other
		{"regulated", []string{"regulated"}, []string{"C-01.04", "C-01.05", "C-01.07"}},
	} {
		t.Run("profile-"+tc.profile, func(t *testing.T) {
			t.Parallel()
			fw := scopeFramework()
			scope, err := fw.Scope(tc.profile)
			require.NoError(t, err)
			require.Equal(t, tc.profile, scope.Profile())
			require.Equal(t, tc.profiles, scope.Profiles())

			applicable := scope.Requirements(fw.Controls[0])
			got := make([]string, 0, len(applicable))
			for _, r := range applicable {
				got = append(got, r.ID)
			}
			require.Equal(t, tc.applies, got)

			// Nothing is owed for a retired control
			require.Empty(t, scope.Requirements(fw.Controls[1]))
			require.False(t, scope.Applies(fw.Controls[1], fw.Controls[1].Requirements[0]))
		})
	}
}

func TestScopeUnknownProfile(t *testing.T) {
	t.Parallel()
	scope, err := scopeFramework().Scope("maturity-9")
	require.ErrorIs(t, err, ErrUnknownProfile)
	require.Nil(t, scope)
}

// Documents may already list, on each requirement, every level it applies
// in. The scope is the same either way.
func TestScopeCumulativeDocument(t *testing.T) {
	t.Parallel()
	fw := scopeFramework()
	fw.Controls[0].Requirements[0].Profiles = []string{"maturity-1", "maturity-2", "maturity-3"}
	scope, err := fw.Scope("maturity-2")
	require.NoError(t, err)
	require.True(t, scope.Applies(fw.Controls[0], fw.Controls[0].Requirements[0]))
}

func TestScopeNil(t *testing.T) {
	t.Parallel()
	scope, err := scopeFramework().Scope("")
	require.NoError(t, err)
	require.False(t, scope.Applies(nil, &Requirement{}))
	require.False(t, scope.Applies(&Control{}, nil))
	require.Nil(t, scope.Requirements(nil))

	// The profiles returned are a copy
	scope, err = scopeFramework().Scope("maturity-2")
	require.NoError(t, err)
	scope.Profiles()[0] = "changed"
	require.Equal(t, []string{"maturity-1", "maturity-2"}, scope.Profiles())
}
