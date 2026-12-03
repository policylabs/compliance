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

// labels returns "label source status" of each evidence, in order.
func labels(evidence []*compliance.Evidence) []string {
	ret := make([]string, 0, len(evidence))
	for _, e := range evidence {
		ret = append(ret, e.Label()+" "+e.Source+" "+e.Status)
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
	att := &compliance.Attestation{PredicateType: "https://carabiner.dev/ampel/resultset/v0", Verified: true}
	evidence := FromResultSet(set, WithAttestation(att))

	// One for each control of each policy, with the status of the policy
	require.Equal(t, []string{
		"OSPS-AC-01 mfa PASS",
		"OSPS-AC-03.01 branches FAIL",
		"baseline-AC-03.02 branches FAIL",
		"SLSA-BUILD-LEVEL_1 builder SOFTFAIL",
		"OSPS-AC-01 gated SKIP",
	}, labels(evidence))

	first := evidence[0]
	require.Equal(t, compliance.FrameworkRef{ID: "OSPS", Name: "OSPS Baseline", URI: definition}, first.Framework)
	require.Equal(t, compliance.ControlRef{Class: "AC", ID: "01", Title: "Require MFA"}, first.Control)
	require.Equal(t, &compliance.Subject{
		Name: "app", URI: "pkg:generic/app", Digest: map[string]string{"sha256": "deadbeef"},
	}, first.Subject)
	require.Equal(t, evalDate, first.Date)
	require.Same(t, att, first.Attestation)

	// The other id names the same definition. It keeps the id its
	// author used and gets the definition.
	require.Equal(t, "baseline", evidence[2].Framework.ID)
	require.Equal(t, definition, evidence[2].Framework.URI)

	// A framework the set does not declare has only the id
	require.Equal(t, compliance.FrameworkRef{ID: "SLSA"}, evidence[3].Framework)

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
	evidence := FromResultSet(merged)
	require.Len(t, evidence, 1)
	require.Equal(t, definition, evidence[0].Framework.URI)

	// Without it there is nothing to tell the framework by but its id
	merged.Compliance = nil
	evidence = FromResultSet(merged)
	require.Equal(t, compliance.FrameworkRef{ID: "OSPS"}, evidence[0].Framework)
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

	evidence := FromResultGroup(group, WithFrameworks(frameworkRef("FW", "", definition)))
	require.Equal(t, expect, labels(evidence))
	for _, e := range evidence {
		require.Equal(t, definition, e.Framework.URI)
	}

	// A block takes the subject and the date of its group
	require.Equal(t, map[string]string{"sha256": "feedface"}, evidence[1].Subject.Digest)
	require.Equal(t, evalDate, evidence[1].Date)
	require.Equal(t, map[string]string{"sha256": "deadbeef"}, evidence[2].Subject.Digest)

	// In a set
	set := &papi.ResultSet{Groups: []*papi.ResultGroup{group}}
	require.Equal(t, expect, labels(FromResultSet(set)))
}

func TestFromResult(t *testing.T) {
	t.Parallel()
	r := result("p", papi.StatusPASS, ctl("OSPS", "AC", "01", ""))

	evidence := FromResult(r)
	require.Equal(t, []string{"OSPS-AC-01 p PASS"}, labels(evidence))
	require.Equal(t, compliance.FrameworkRef{ID: "OSPS"}, evidence[0].Framework)
	require.Nil(t, evidence[0].Attestation)

	evidence = FromResult(r, WithFrameworks(frameworkRef("OSPS", "Baseline", definition)))
	require.Equal(t, compliance.FrameworkRef{ID: "OSPS", Name: "Baseline", URI: definition}, evidence[0].Framework)
	require.Nil(t, r.GetCompliance())

	// The summary of the result itself comes first
	summarized, ok := proto.Clone(r).(*papi.Result)
	require.True(t, ok)
	summarized.SummarizeCompliance([]*papi.FrameworkRef{frameworkRef("OSPS", "", "https://example.com/recorded")})
	evidence = FromResult(summarized, WithFrameworks(frameworkRef("OSPS", "", definition)))
	require.Equal(t, "https://example.com/recorded", evidence[0].Framework.URI)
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

// Results with no subject or date give evidence with none.
func TestMissingSubjectAndDate(t *testing.T) {
	t.Parallel()
	evidence := FromResult(&papi.Result{
		Status: papi.StatusPASS,
		Meta:   &papi.Meta{Controls: []*papi.Control{ctl("FW", "", "A", "")}},
	})
	require.Len(t, evidence, 1)
	require.Nil(t, evidence[0].Subject)
	require.True(t, evidence[0].Date.IsZero())
	require.Empty(t, evidence[0].Source)
}
