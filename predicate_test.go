// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package compliance

import (
	"testing"
	"time"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	v0 "github.com/policylabs/compliance/api/v0"
)

// The predicate of a report says what the check found, of what framework
// and with which choices, and nothing the outcome was not drawn from.
func TestReportPredicate(t *testing.T) {
	t.Parallel()
	fw := checkFramework()
	fw.Title, fw.Version = "Framework", "v1"
	fw.Classes = []*Class{{ID: "A"}, {ID: "keys", Parent: "A"}}
	fw.Controls[0].Title = "First"
	fw.Controls[0].Class = "keys"
	fw.Controls[0].Items[0].Text = "Ask for a second factor."
	fw.Controls[1].Class = "A"
	catalog := &Definition{URI: "https://example.com/catalog.json", Digest: map[string]string{"sha256": "cc"}}
	fw.Definition = &Definition{
		URI:    "https://example.com/profile.json",
		Digest: map[string]string{"sha256": "aa"},
		Imports: []*Definition{
			{URI: "https://example.com/base.json", Digest: map[string]string{"sha256": "bb"}, Imports: []*Definition{catalog}},
			// A document reached twice is told once
			catalog,
		},
	}

	results := &v0.Attestation{
		Attestation:   &intoto.ResourceDescriptor{Uri: "file:results.json", Digest: map[string]string{"sha256": "dd"}},
		PredicateType: "https://carabiner.dev/ampel/resultset/v0",
		Signers:       []string{"ci@example.com"},
	}
	sourced := func(e *Assessment) *Assessment {
		e.Source = results
		return e
	}
	passed := sourced(ev("mfa", "01.01", StatusPass))
	passed.Evidence = []*v0.Attestation{{PredicateType: "https://slsa.dev/provenance/v1"}}
	whole := sourced(ev("branches", "02", StatusFail))
	whole.Inconclusive = true
	whole.Messages = []string{"no provenance"}
	whole.Guidance = []string{"publish a provenance attestation"}

	report, err := Check(fw, []*Assessment{
		passed, whole,
		// Stated by no attestation: it counts, and is reported as it is
		ev("untraced", "03", StatusPass),
		// Of a policy that did not apply: it says why nothing else does
		sourced(ev("skipped", "01.01", StatusSkip)),
		// Not of the framework
		sourced(&Assessment{Assessment: verdict("other", StatusPass), Framework: FrameworkRef{ID: "ELSE"}, Control: ControlRef{ID: "01"}}),
	}, &Options{
		Profile: "l2", AllowNotEvaluated: true, Exclude: []*v0.Exclusion{{Id: "fw-a-01.02", Reason: "not ours to do"}}, Aliases: []string{"FW"},
	})
	require.NoError(t, err)
	require.Len(t, report.Unmatched, 1)

	checker := &v0.Checker{Id: "https://example.com/checker", Version: "v1.2.3"}
	checked := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	predicate := report.Predicate(checker, checked)

	require.True(t, proto.Equal(checker, predicate.GetChecker()))
	require.NotSame(t, checker, predicate.GetChecker())
	require.Equal(t, checked, predicate.GetTimeChecked().AsTime())
	require.Equal(t, "l2", predicate.GetProfile())
	require.Equal(t, report.Status, predicate.GetStatus())
	require.Equal(t, report.Complete, predicate.GetComplete())
	require.True(t, proto.Equal(&v0.Parameters{
		AllowNotEvaluated: true, Excluded: []*v0.Exclusion{{Id: "FW-A-01.02", Reason: "not ours to do"}}, Aliases: []string{"FW"},
	}, predicate.GetParameters()))

	require.True(t, proto.Equal(&v0.Framework{
		Id: "fw", Title: "Framework", Version: "v1",
		Definition: &intoto.ResourceDescriptor{Uri: "https://example.com/profile.json", Digest: map[string]string{"sha256": "aa"}},
		Imports: []*intoto.ResourceDescriptor{
			{Uri: "https://example.com/base.json", Digest: map[string]string{"sha256": "bb"}},
			{Uri: "https://example.com/catalog.json", Digest: map[string]string{"sha256": "cc"}},
		},
	}, predicate.GetFramework()), predicate.GetFramework())

	// Every control of the framework is in it, in its order
	require.Len(t, predicate.GetControls(), len(report.Controls))
	for i, control := range predicate.GetControls() {
		require.Equal(t, report.Controls[i].Control.ID, control.GetId())
		require.Equal(t, report.Controls[i].Status, control.GetStatus())
		require.Len(t, control.GetItems(), len(report.Controls[i].Items))
		for j, item := range control.GetItems() {
			require.Equal(t, report.Controls[i].Items[j].Item.ID, item.GetId())
			require.Equal(t, report.Controls[i].Items[j].Status, item.GetStatus())
			require.Equal(t, report.Controls[i].Items[j].Inherited, item.GetInherited())
		}
	}

	first := predicate.GetControls()[0]
	require.Equal(t, "First", first.GetTitle())
	require.Equal(t, "A-keys", first.GetClass(), "the classes it is reached through, as a label writes them")
	require.Empty(t, first.GetAssessments())
	require.Equal(t, "Ask for a second factor.", first.GetItems()[0].GetText())
	require.Empty(t, first.GetItems()[1].GetText())
	require.Len(t, first.GetItems()[0].GetAssessments(), 2)
	require.Equal(t, StatusPass, first.GetItems()[0].GetStatus())
	require.Equal(t, StatusSkip, first.GetItems()[0].GetAssessments()[1].GetStatus())
	require.True(t, proto.Equal(passed.Assessment, first.GetItems()[0].GetAssessments()[0]))
	require.NotSame(t, passed.Assessment, first.GetItems()[0].GetAssessments()[0])
	require.Equal(t, StatusExcluded, first.GetItems()[1].GetStatus())

	second := predicate.GetControls()[1]
	require.Equal(t, "A", second.GetClass())
	require.Len(t, second.GetAssessments(), 1)
	require.True(t, second.GetAssessments()[0].GetInconclusive())
	require.Equal(t, []string{"no provenance"}, second.GetAssessments()[0].GetMessages())
	require.Equal(t, []string{"publish a provenance attestation"}, second.GetAssessments()[0].GetGuidance())
	require.True(t, second.GetItems()[0].GetInherited())
	require.Empty(t, second.GetItems()[0].GetAssessments())

	third := predicate.GetControls()[2]
	require.Empty(t, third.GetClass())
	require.Equal(t, StatusPass, third.GetStatus(), "the status stands")
	require.Len(t, third.GetAssessments(), 1)
	require.Equal(t, "untraced", third.GetAssessments()[0].GetPolicy().GetName())
	require.Nil(t, third.GetAssessments()[0].GetSource(), "nobody else answers for it")

	// It is read back as it was written
	data, err := protojson.Marshal(predicate)
	require.NoError(t, err)
	back := &v0.Report{}
	require.NoError(t, protojson.Unmarshal(data, back))
	require.True(t, proto.Equal(predicate, back))
	require.NotContains(t, string(data), "ELSE")
}

// A report of little still makes a predicate.
func TestReportPredicateBare(t *testing.T) {
	t.Parallel()
	var none *Report
	require.Nil(t, none.Predicate(nil, time.Time{}))

	report, err := Check(&Framework{ID: "fw", Controls: []*Control{{ID: "C"}}}, nil, nil)
	require.NoError(t, err)
	predicate := report.Predicate(nil, time.Time{})
	require.Nil(t, predicate.GetChecker())
	require.Nil(t, predicate.GetTimeChecked())
	require.Nil(t, predicate.GetFramework().GetDefinition())
	require.Empty(t, predicate.GetFramework().GetImports())
	require.Len(t, predicate.GetControls(), 1)
	require.Equal(t, StatusNotEvaluated, predicate.GetControls()[0].GetStatus())
	require.Equal(t, "https://policylabs.dev/compliance/report/v0", v0.PredicateType)
}
