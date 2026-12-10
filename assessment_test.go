// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package compliance

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAssessmentLabel(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		framework string
		control   ControlRef
		expect    string
	}{
		{"all-parts", "OSPS", ControlRef{Class: "AC", ID: "03", Item: "01"}, "OSPS-AC-03.01"},
		{"no-item", "OSPS", ControlRef{Class: "AC", ID: "03"}, "OSPS-AC-03"},
		{"no-class", "FOO", ControlRef{ID: "BAR"}, "FOO-BAR"},
		{"no-framework", "", ControlRef{Class: "AC", ID: "03", Item: "01"}, "AC-03.01"},
		{"id-only", "", ControlRef{ID: "03"}, "03"},
		{"slsa", "SLSA", ControlRef{Class: "BUILD", ID: "LEVEL_3"}, "SLSA-BUILD-LEVEL_3"},
		{"no-id", "OSPS", ControlRef{Class: "AC", Item: "01"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := &Assessment{Framework: FrameworkRef{ID: tc.framework}, Control: tc.control}
			require.Equal(t, tc.expect, e.Label())
		})
	}
}
