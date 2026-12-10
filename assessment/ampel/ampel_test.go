// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package ampel

import (
	"testing"
	"time"

	intoto "github.com/in-toto/attestation/go/v1"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/policylabs/compliance"
	v0 "github.com/policylabs/compliance/api/v0"
)

const definition = "https://example.com/osps.gemara.yaml"

var (
	evalDate = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	subject  = &intoto.ResourceDescriptor{
		Name: "app", Uri: "pkg:generic/app", Digest: map[string]string{"sha256": "deadbeef"},
	}
)

func ctl(framework, class, id, item string) *papi.Control {
	return &papi.Control{Framework: framework, Class: class, Id: id, Item: item}
}

func result(id, status string, controls ...*papi.Control) *papi.Result {
	return &papi.Result{
		Status:  status,
		Policy:  &papi.PolicyRef{Id: id},
		Meta:    &papi.Meta{Controls: controls},
		Subject: subject,
		DateEnd: timestamppb.New(evalDate),
	}
}

func frameworkRef(id, name, uri string) *papi.FrameworkRef {
	ref := &papi.FrameworkRef{Id: id, Name: name}
	if uri != "" {
		ref.Definition = &intoto.ResourceDescriptor{Uri: uri}
	}
	return ref
}

// labels returns "label policy status" of each assessment, in order.
func labels(assessments []*compliance.Assessment) []string {
	ret := make([]string, 0, len(assessments))
	for _, e := range assessments {
		ret = append(ret, e.Label()+" "+e.GetPolicy().GetName()+" "+e.GetStatus())
	}
	return ret
}

func TestFromResultSet(t *testing.T) {
	t.Parallel()
	set := &papi.ResultSet{
		Meta: &papi.PolicySetMeta{Frameworks: []*papi.FrameworkRef{
			frameworkRef("OSPS", "OSPS Baseline", definition),
			frameworkRef("baseline", "", definition),
		}},
		Results: []*papi.Result{
			result("mfa", papi.StatusPASS, &papi.Control{
				Framework: "OSPS", Class: "AC", Id: "01", Title: "Require MFA",
			}),
			result("branches", papi.StatusFAIL, ctl("OSPS", "AC", "03", "01"), ctl("baseline", "AC", "03", "02")),
			result("builder", papi.StatusSOFTFAIL, ctl("SLSA", "BUILD", "LEVEL_1", "")),
			result("gated", papi.StatusSKIP, ctl("OSPS", "AC", "01", "")),
			// Bound to nothing: no controls, and a control with no id
			result("unbound", papi.StatusPASS),
			result("no-id", papi.StatusPASS, ctl("OSPS", "AC", "", "")),
		},
	}
	att := &v0.Attestation{PredicateType: "https://carabiner.dev/ampel/resultset/v0"}
	assessments := FromResultSet(set, WithAttestation(att))

	// One for each control of each policy, with the status of the policy
	require.Equal(t, []string{
		"OSPS-AC-01 mfa PASS",
		"OSPS-AC-03.01 branches FAIL",
		"baseline-AC-03.02 branches FAIL",
		"SLSA-BUILD-LEVEL_1 builder SOFTFAIL",
		"OSPS-AC-01 gated SKIP",
	}, labels(assessments))

	first := assessments[0]
	require.Equal(t, compliance.FrameworkRef{ID: "OSPS", Name: "OSPS Baseline", URI: definition}, first.Framework)
	require.Equal(t, compliance.ControlRef{Class: "AC", ID: "01", Title: "Require MFA"}, first.Control)
	require.Equal(t, &compliance.Subject{
		Name: "app", URI: "pkg:generic/app", Digest: map[string]string{"sha256": "deadbeef"},
	}, first.Subject)
	require.Equal(t, evalDate, first.GetTime().AsTime())
	require.Same(t, att, first.Source)

	// The other id names the same definition. It keeps the id its
	// author used and gets the definition.
	require.Equal(t, "baseline", assessments[2].Framework.ID)
	require.Equal(t, definition, assessments[2].Framework.URI)

	// A framework the set does not declare has only the id
	require.Equal(t, compliance.FrameworkRef{ID: "SLSA"}, assessments[3].Framework)

	// Reading does not summarize the results
	require.Nil(t, set.GetCompliance())
	require.Nil(t, set.GetResults()[0].GetCompliance())
}

// The summary the verifier recorded is what resolves the frameworks. The
// results of several sets merged have no other place that says them.
func TestRecordedSummaryResolvesFrameworks(t *testing.T) {
	t.Parallel()
	withMeta := &papi.ResultSet{
		Meta:    &papi.PolicySetMeta{Frameworks: []*papi.FrameworkRef{frameworkRef("OSPS", "", definition)}},
		Results: []*papi.Result{result("p", papi.StatusPASS, ctl("OSPS", "AC", "01", ""))},
	}
	withMeta.SummarizeCompliance()

	merged := &papi.ResultSet{Results: withMeta.GetResults(), Compliance: withMeta.GetCompliance()}
	assessments := FromResultSet(merged)
	require.Len(t, assessments, 1)
	require.Equal(t, definition, assessments[0].Framework.URI)

	// Without it there is nothing to tell the framework by but its id
	merged.Compliance = nil
	assessments = FromResultSet(merged)
	require.Equal(t, compliance.FrameworkRef{ID: "OSPS"}, assessments[0].Framework)
}

func TestFromResultGroup(t *testing.T) {
	t.Parallel()
	groupSubject := &intoto.ResourceDescriptor{Digest: map[string]string{"sha256": "feedface"}}
	group := &papi.ResultGroup{
		Status:  papi.StatusPASS,
		Group:   &papi.PolicyGroupRef{Id: "group"},
		Meta:    &papi.PolicyGroupMeta{Controls: []*papi.Control{ctl("FW", "", "G", "")}},
		Subject: groupSubject,
		DateEnd: timestamppb.New(evalDate),
		EvalResults: []*papi.BlockEvalResult{{
			Id:     "block",
			Status: papi.StatusPASS,
			Meta:   &papi.PolicyBlockMeta{Controls: []*papi.Control{ctl("FW", "", "B", "")}},
			Results: []*papi.Result{
				result("alt-1", papi.StatusFAIL, ctl("FW", "", "P", "")),
				result("alt-2", papi.StatusPASS),
			},
		}},
	}
	expect := []string{"FW-G group PASS", "FW-B block PASS", "FW-P alt-1 FAIL"}

	assessments := FromResultGroup(group, WithFrameworks(frameworkRef("FW", "", definition)))
	require.Equal(t, expect, labels(assessments))
	for _, e := range assessments {
		require.Equal(t, definition, e.Framework.URI)
	}

	// A block takes the subject and the date of its group
	require.Equal(t, map[string]string{"sha256": "feedface"}, assessments[1].Subject.Digest)
	require.Equal(t, evalDate, assessments[1].GetTime().AsTime())
	require.Equal(t, map[string]string{"sha256": "deadbeef"}, assessments[2].Subject.Digest)

	// In a set
	set := &papi.ResultSet{Groups: []*papi.ResultGroup{group}}
	require.Equal(t, expect, labels(FromResultSet(set)))
}

// An assessment says more of an evaluation than how it ended: what the
// policy checks, what did not hold, the group it is in, and the policies a
// group or a block was drawn from.
func TestAssessmentDetail(t *testing.T) {
	t.Parallel()
	failed := result("alt-1", papi.StatusFAIL, ctl("FW", "", "P", ""))
	failed.Meta.Description = "Checks the first alternative"
	failed.EvalResults = []*papi.EvalResult{
		{Status: papi.StatusPASS},
		{Status: papi.StatusFAIL, Error: &papi.Error{Message: "no provenance", Guidance: "attest it"}},
		{Status: papi.StatusFAIL, Error: &papi.Error{Message: "wrong builder"}},
		// The same message twice is told once
		{Status: papi.StatusFAIL, Error: &papi.Error{Message: "no provenance"}},
	}
	passed := result("alt-2", papi.StatusPASS)
	other := result("other", papi.StatusPASS)
	other.Meta.Description = "Checks something else"

	group := &papi.ResultGroup{
		Status: papi.StatusFAIL,
		Error:  "one of the blocks failed",
		Group:  &papi.PolicyGroupRef{Id: "group"},
		Meta:   &papi.PolicyGroupMeta{Controls: []*papi.Control{ctl("FW", "", "G", "")}},
		EvalResults: []*papi.BlockEvalResult{
			{
				Id:      "block",
				Status:  papi.StatusFAIL,
				Error:   &papi.Error{Message: "no alternative passed"},
				Meta:    &papi.PolicyBlockMeta{Controls: []*papi.Control{ctl("FW", "", "B", "")}},
				Results: []*papi.Result{failed, passed},
			},
			{Id: "second", Status: papi.StatusPASS, Results: []*papi.Result{other}},
		},
	}
	assessments := FromResultGroup(group)
	require.Equal(t, []string{"FW-G group FAIL", "FW-B block FAIL", "FW-P alt-1 FAIL"}, labels(assessments))

	errs := []string{"no provenance", "wrong builder"}
	first := &compliance.Part{
		Policy: "alt-1", Status: papi.StatusFAIL, Description: "Checks the first alternative", Messages: errs,
	}
	second := &compliance.Part{Policy: "alt-2", Status: papi.StatusPASS}
	third := &compliance.Part{Policy: "other", Status: papi.StatusPASS, Description: "Checks something else"}

	// The group is drawn from the policies of all its blocks
	require.Empty(t, assessments[0].PolicyGroup)
	require.Equal(t, []string{"one of the blocks failed"}, assessments[0].Messages)
	require.Equal(t, []*compliance.Part{first, second, third}, assessments[0].Parts)

	// A block from its own, and it is of its group
	require.Equal(t, "group", assessments[1].PolicyGroup)
	require.Equal(t, []string{"no alternative passed"}, assessments[1].Messages)
	require.Equal(t, []*compliance.Part{first, second}, assessments[1].Parts)

	// A policy is made of nothing else
	require.Equal(t, "group", assessments[2].PolicyGroup)
	require.Equal(t, "Checks the first alternative", assessments[2].Description)
	require.Equal(t, errs, assessments[2].Messages)
	require.Empty(t, assessments[2].Parts)

	// A policy outside any group names none
	alone := FromResult(failed)
	require.Len(t, alone, 1)
	require.Empty(t, alone[0].PolicyGroup)
	require.Equal(t, errs, alone[0].Messages)

	// Nothing is made up when the results say nothing
	plain := FromResult(result("plain", papi.StatusPASS, ctl("FW", "", "P", "")))
	require.Empty(t, plain[0].Description)
	require.Empty(t, plain[0].Messages)
	require.Empty(t, plain[0].Parts)
}

func TestFromResult(t *testing.T) {
	t.Parallel()
	r := result("p", papi.StatusPASS, ctl("OSPS", "AC", "01", ""))

	assessments := FromResult(r)
	require.Equal(t, []string{"OSPS-AC-01 p PASS"}, labels(assessments))
	require.Equal(t, compliance.FrameworkRef{ID: "OSPS"}, assessments[0].Framework)
	require.Nil(t, assessments[0].Source)

	assessments = FromResult(r, WithFrameworks(frameworkRef("OSPS", "Baseline", definition)))
	require.Equal(t, compliance.FrameworkRef{ID: "OSPS", Name: "Baseline", URI: definition}, assessments[0].Framework)
	require.Nil(t, r.GetCompliance())

	// The summary of the result itself comes first
	summarized, ok := proto.Clone(r).(*papi.Result)
	require.True(t, ok)
	summarized.SummarizeCompliance([]*papi.FrameworkRef{frameworkRef("OSPS", "", "https://example.com/recorded")})
	assessments = FromResult(summarized, WithFrameworks(frameworkRef("OSPS", "", definition)))
	require.Equal(t, "https://example.com/recorded", assessments[0].Framework.URI)
}

func TestFromResults(t *testing.T) {
	t.Parallel()
	r := result("p", papi.StatusPASS, ctl("FW", "", "A", ""))
	for name, results := range map[string]papi.Results{
		"result": r,
		"set":    &papi.ResultSet{Results: []*papi.Result{r}},
		"group": &papi.ResultGroup{
			EvalResults: []*papi.BlockEvalResult{{Results: []*papi.Result{r}}},
		},
	} {
		require.Equal(t, []string{"FW-A p PASS"}, labels(FromResults(results)), name)
	}
	require.Nil(t, FromResults(nil))
	require.Nil(t, FromResultSet(nil))
	require.Nil(t, FromResult(nil))
	require.Nil(t, FromResultGroup(nil))
}

// Results with no subject or date give assessments with none.
func TestMissingSubjectAndDate(t *testing.T) {
	t.Parallel()
	assessments := FromResult(&papi.Result{
		Status: papi.StatusPASS,
		Meta:   &papi.Meta{Controls: []*papi.Control{ctl("FW", "", "A", "")}},
	})
	require.Len(t, assessments, 1)
	require.Nil(t, assessments[0].Subject)
	require.Nil(t, assessments[0].Time)
	require.Empty(t, assessments[0].GetPolicy().GetName())
}
