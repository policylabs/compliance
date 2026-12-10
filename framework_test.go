// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package compliance

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// testFramework returns a small framework that holds together: two
// profiles that are levels, one class and two controls.
func testFramework() *Framework {
	return &Framework{
		ID:      "test-framework",
		Title:   "Test Framework",
		Version: "v1",
		Profiles: []*Profile{
			{ID: "maturity-1", Title: "Maturity 1"},
			{ID: "maturity-2", Title: "Maturity 2"},
		},
		Levels:  [][]string{{"maturity-1", "maturity-2"}},
		Classes: []*Class{{ID: "AC", Title: "Access Control"}},
		Controls: []*Control{
			{
				ID: "FW-AC-01", Title: "First", Class: "AC",
				Items: []*Item{
					{ID: "FW-AC-01.01", Text: "one", Profiles: []string{"maturity-1", "maturity-2"}},
				},
			},
			{
				ID: "FW-AC-02", Title: "Second", Class: "AC",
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

	require.Equal(t, "Access Control", fw.Class("AC").Title)
	require.Nil(t, fw.Class("BR"))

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
		{"class-without-id", func(fw *Framework) {
			fw.Classes = append(fw.Classes, &Class{})
		}, "class #1 has no id"},
		{"class-twice", func(fw *Framework) {
			fw.Classes = append(fw.Classes, &Class{ID: "AC"})
		}, `class "AC" is defined more than once`},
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
		{"class-in-unknown-class", func(fw *Framework) {
			fw.Classes[0].Parent = "BR"
		}, `class "AC" is in class "BR"`},
		{"class-in-itself", func(fw *Framework) {
			fw.Classes[0].Parent = "AC"
		}, `class "AC" is nested in itself`},
		{"classes-in-a-circle", func(fw *Framework) {
			fw.Classes[0].Parent = "BR"
			fw.Classes = append(fw.Classes, &Class{ID: "BR", Parent: "AC"})
		}, `class "BR" is nested in itself`},
		{"control-in-unknown-class", func(fw *Framework) {
			fw.Controls[0].Class = "BR"
		}, `control "FW-AC-01" is in class "BR"`},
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
	fw.Controls[0].Class = "BR"
	fw.Levels = append(fw.Levels, []string{"maturity-9"})
	err := fw.Validate()
	require.ErrorContains(t, err, `class "BR"`)
	require.ErrorContains(t, err, `"maturity-9"`)
}

// The path of a class is the classes it is nested in, from the top.
func TestClassPath(t *testing.T) {
	t.Parallel()
	fw := testFramework()
	keys := &Class{ID: "AC-keys", Parent: "AC"}
	rotation := &Class{ID: "AC-keys-rotation", Parent: "AC-keys"}
	fw.Classes = append(fw.Classes, keys, rotation)
	require.NoError(t, fw.Validate())

	require.Equal(t, []*Class{fw.Classes[0]}, fw.ClassPath("AC"))
	require.Equal(t, []*Class{fw.Classes[0], keys, rotation}, fw.ClassPath("AC-keys-rotation"))
	require.Nil(t, fw.ClassPath("BR"))

	// Written as one string, a class is its path joined
	require.Equal(t, "AC", fw.ClassLabel("AC"))
	require.Equal(t, "AC-AC-keys-AC-keys-rotation", fw.ClassLabel("AC-keys-rotation"))
	require.Empty(t, fw.ClassLabel("BR"))

	// A path stops at a parent that is not there, and does not go round
	keys.Parent = "gone"
	require.Equal(t, []*Class{keys, rotation}, fw.ClassPath("AC-keys-rotation"))
	keys.Parent = "AC-keys-rotation"
	require.Len(t, fw.ClassPath("AC-keys"), 2)
}

// A framework written as JSON reads back the same, and says nothing of
// what it does not have.
func TestFrameworkJSON(t *testing.T) {
	t.Parallel()
	fw := testFramework()
	fw.Definition = &Definition{
		URI:     "https://example.com/fw.yaml",
		Digest:  map[string]string{"sha256": "cafe"},
		Imports: []*Definition{{URI: "https://example.com/base.yaml"}},
	}
	fw.References = []*Reference{{ID: "REF", URL: "https://example.com/ref"}}
	fw.Controls[0].Links = []*Link{{Rel: "reference", Href: "#REF"}}
	fw.Controls[0].Mappings = []*Mapping{{Reference: "REF", Entries: []string{"1.2"}}}
	fw.Controls[1].Retired, fw.Controls[1].ReplacedBy = true, "FW-AC-01"

	data, err := json.Marshal(fw)
	require.NoError(t, err)
	back := &Framework{}
	require.NoError(t, json.Unmarshal(data, back))
	require.Equal(t, fw, back)

	bare, err := json.Marshal(&Framework{ID: "bare", Controls: []*Control{{ID: "C", Items: []*Item{{ID: "C.1"}}}}})
	require.NoError(t, err)
	require.JSONEq(t, `{"id": "bare", "controls": [{"id": "C", "items": [{"id": "C.1"}]}]}`, string(bare))
}

// A class written as JSON says its parent only when it has one.
func TestClassJSON(t *testing.T) {
	t.Parallel()
	top, err := json.Marshal(&Class{ID: "AC", Title: "Access Control"})
	require.NoError(t, err)
	require.JSONEq(t, `{"id": "AC", "title": "Access Control"}`, string(top))

	nested, err := json.Marshal(&Class{ID: "AC-keys", Parent: "AC"})
	require.NoError(t, err)
	require.JSONEq(t, `{"id": "AC-keys", "parent": "AC"}`, string(nested))
}

// A control with no class is fine: not every definition has sections.
func TestFrameworkValidateNoClass(t *testing.T) {
	t.Parallel()
	fw := testFramework()
	fw.Classes = nil
	fw.Controls[0].Class = ""
	fw.Controls[1].Class = ""
	require.NoError(t, fw.Validate())
}
