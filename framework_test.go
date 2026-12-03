// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package compliance

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// testFramework returns a small framework that holds together: two
// profiles that are levels, one group and two controls.
func testFramework() *Framework {
	return &Framework{
		ID:      "test-framework",
		Title:   "Test Framework",
		Version: "v1",
		Profiles: []*Profile{
			{ID: "maturity-1", Title: "Maturity 1"},
			{ID: "maturity-2", Title: "Maturity 2"},
		},
		Levels: [][]string{{"maturity-1", "maturity-2"}},
		Groups: []*Group{{ID: "AC", Title: "Access Control"}},
		Controls: []*Control{
			{
				ID: "FW-AC-01", Title: "First", Group: "AC",
				Requirements: []*Requirement{
					{ID: "FW-AC-01.01", Text: "one", Profiles: []string{"maturity-1", "maturity-2"}},
				},
			},
			{
				ID: "FW-AC-02", Title: "Second", Group: "AC",
				Requirements: []*Requirement{
					{ID: "FW-AC-02.01", Text: "one", Profiles: []string{"maturity-2"}},
					{ID: "FW-AC-02.02", Text: "two"},
				},
			},
		},
	}
}

func TestFrameworkLookups(t *testing.T) {
	t.Parallel()
	fw := testFramework()

	require.Equal(t, "Maturity 2", fw.Profile("maturity-2").Title)
	require.Nil(t, fw.Profile("maturity-3"))

	require.Equal(t, "Access Control", fw.Group("AC").Title)
	require.Nil(t, fw.Group("BR"))

	require.Equal(t, "Second", fw.Control("FW-AC-02").Title)
	require.Nil(t, fw.Control("FW-AC-03"))
	require.Nil(t, fw.Control("fw-ac-02"), "ids are compared as written")

	req, ctl := fw.Requirement("FW-AC-02.02")
	require.Equal(t, "two", req.Text)
	require.Equal(t, "FW-AC-02", ctl.ID)

	req, ctl = fw.Requirement("FW-AC-02.03")
	require.Nil(t, req)
	require.Nil(t, ctl)

	// A control id is not a requirement id
	req, _ = fw.Requirement("FW-AC-02")
	require.Nil(t, req)
}

func TestFrameworkValidate(t *testing.T) {
	t.Parallel()
	require.NoError(t, testFramework().Validate())
	require.NoError(t, (&Framework{}).Validate(), "an empty framework holds together")

	for _, tc := range []struct {
		name   string
		mutate func(*Framework)
		expect string
	}{
		{"profile-without-id", func(fw *Framework) {
			fw.Profiles = append(fw.Profiles, &Profile{})
		}, "profile #2 has no id"},
		{"profile-twice", func(fw *Framework) {
			fw.Profiles = append(fw.Profiles, &Profile{ID: "maturity-1"})
		}, `profile "maturity-1" is defined more than once`},
		{"group-without-id", func(fw *Framework) {
			fw.Groups = append(fw.Groups, &Group{})
		}, "group #1 has no id"},
		{"group-twice", func(fw *Framework) {
			fw.Groups = append(fw.Groups, &Group{ID: "AC"})
		}, `group "AC" is defined more than once`},
		{"level-not-a-profile", func(fw *Framework) {
			fw.Levels = append(fw.Levels, []string{"maturity-9"})
		}, `level set #1 names "maturity-9", which is not a profile`},
		{"level-in-two-sets", func(fw *Framework) {
			fw.Levels = append(fw.Levels, []string{"maturity-2"})
		}, `profile "maturity-2" is a level more than once`},
		{"level-twice-in-a-set", func(fw *Framework) {
			fw.Levels[0] = append(fw.Levels[0], "maturity-1")
		}, `profile "maturity-1" is a level more than once`},
		{"control-without-id", func(fw *Framework) {
			fw.Controls = append(fw.Controls, &Control{})
		}, "control #2 has no id"},
		{"control-twice", func(fw *Framework) {
			fw.Controls = append(fw.Controls, &Control{ID: "FW-AC-01"})
		}, `control "FW-AC-01" is defined more than once`},
		{"control-in-unknown-group", func(fw *Framework) {
			fw.Controls[0].Group = "BR"
		}, `control "FW-AC-01" is in group "BR"`},
		{"requirement-without-id", func(fw *Framework) {
			fw.Controls[0].Requirements = append(fw.Controls[0].Requirements, &Requirement{})
		}, `requirement #1 of control "FW-AC-01" has no id`},
		{"requirement-twice-across-controls", func(fw *Framework) {
			fw.Controls[1].Requirements = append(fw.Controls[1].Requirements, &Requirement{ID: "FW-AC-01.01"})
		}, `requirement "FW-AC-01.01" is defined more than once`},
		{"requirement-in-unknown-profile", func(fw *Framework) {
			fw.Controls[0].Requirements[0].Profiles = []string{"maturity-9"}
		}, `requirement "FW-AC-01.01" applies in profile "maturity-9"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fw := testFramework()
			tc.mutate(fw)
			err := fw.Validate()
			require.ErrorIs(t, err, ErrInvalidFramework)
			require.ErrorContains(t, err, tc.expect)
		})
	}

	// Every problem is reported, not only the first
	fw := testFramework()
	fw.Controls[0].Group = "BR"
	fw.Levels = append(fw.Levels, []string{"maturity-9"})
	err := fw.Validate()
	require.ErrorContains(t, err, `group "BR"`)
	require.ErrorContains(t, err, `"maturity-9"`)
}

// A control with no group is fine: not every definition has sections.
func TestFrameworkValidateNoGroup(t *testing.T) {
	t.Parallel()
	fw := testFramework()
	fw.Groups = nil
	fw.Controls[0].Group = ""
	fw.Controls[1].Group = ""
	require.NoError(t, fw.Validate())
}
