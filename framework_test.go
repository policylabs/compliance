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
				Items: []*Item{
					{ID: "FW-AC-01.01", Text: "one", Profiles: []string{"maturity-1", "maturity-2"}},
				},
			},
			{
				ID: "FW-AC-02", Title: "Second", Group: "AC",
				Items: []*Item{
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

	req, ctl := fw.Item("FW-AC-02.02")
	require.Equal(t, "two", req.Text)
	require.Equal(t, "FW-AC-02", ctl.ID)

	req, ctl = fw.Item("FW-AC-02.03")
	require.Nil(t, req)
	require.Nil(t, ctl)

	// A control id is not an item id
	req, _ = fw.Item("FW-AC-02")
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
		{"group-in-unknown-group", func(fw *Framework) {
			fw.Groups[0].Parent = "BR"
		}, `group "AC" is in group "BR"`},
		{"group-in-itself", func(fw *Framework) {
			fw.Groups[0].Parent = "AC"
		}, `group "AC" is nested in itself`},
		{"groups-in-a-circle", func(fw *Framework) {
			fw.Groups[0].Parent = "BR"
			fw.Groups = append(fw.Groups, &Group{ID: "BR", Parent: "AC"})
		}, `group "BR" is nested in itself`},
		{"control-in-unknown-group", func(fw *Framework) {
			fw.Controls[0].Group = "BR"
		}, `control "FW-AC-01" is in group "BR"`},
		{"item-without-id", func(fw *Framework) {
			fw.Controls[0].Items = append(fw.Controls[0].Items, &Item{})
		}, `item #1 of control "FW-AC-01" has no id`},
		{"item-twice-across-controls", func(fw *Framework) {
			fw.Controls[1].Items = append(fw.Controls[1].Items, &Item{ID: "FW-AC-01.01"})
		}, `item "FW-AC-01.01" is defined more than once`},
		{"item-in-unknown-profile", func(fw *Framework) {
			fw.Controls[0].Items[0].Profiles = []string{"maturity-9"}
		}, `item "FW-AC-01.01" applies in profile "maturity-9"`},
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

// The path of a group is the groups it is nested in, from the top.
func TestGroupPath(t *testing.T) {
	t.Parallel()
	fw := testFramework()
	keys := &Group{ID: "AC-keys", Parent: "AC"}
	rotation := &Group{ID: "AC-keys-rotation", Parent: "AC-keys"}
	fw.Groups = append(fw.Groups, keys, rotation)
	require.NoError(t, fw.Validate())

	require.Equal(t, []*Group{fw.Groups[0]}, fw.GroupPath("AC"))
	require.Equal(t, []*Group{fw.Groups[0], keys, rotation}, fw.GroupPath("AC-keys-rotation"))
	require.Nil(t, fw.GroupPath("BR"))

	// A path stops at a parent that is not there, and does not go round
	keys.Parent = "gone"
	require.Equal(t, []*Group{keys, rotation}, fw.GroupPath("AC-keys-rotation"))
	keys.Parent = "AC-keys-rotation"
	require.Len(t, fw.GroupPath("AC-keys"), 2)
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
