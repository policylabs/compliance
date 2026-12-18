// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package ampel

import (
	"testing"
	"time"

	intoto "github.com/in-toto/attestation/go/v1"
	papi "github.com/policylabs/policy/api/v1"
	sapi "github.com/policylabs/signer/api/v1"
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
		Error:  &papi.Error{Message: "one of the blocks failed"},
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

// An assessment says what to do about what did not hold. A group and a
// block give their own guidance when the evaluation wrote one, and for
// lack of it that of what did not pass in them.
func TestAssessmentGuidance(t *testing.T) {
	t.Parallel()
	tenet := func(status, message, guidance string) *papi.EvalResult {
		return &papi.EvalResult{Status: status, Error: &papi.Error{Message: message, Guidance: guidance}}
	}
	build := func() *papi.ResultGroup {
		failed := result("alt-1", papi.StatusFAIL, ctl("FW", "", "P", ""))
		failed.EvalResults = []*papi.EvalResult{
			{Status: papi.StatusPASS},
			tenet(papi.StatusFAIL, "no provenance", "attest it"),
			tenet(papi.StatusFAIL, "wrong builder", ""),
			// The same guidance twice is told once
			tenet(papi.StatusFAIL, "no provenance", "attest it"),
			tenet(papi.StatusFAIL, "no sbom", "publish an sbom"),
		}
		other := result("other", papi.StatusFAIL)
		other.EvalResults = []*papi.EvalResult{tenet(papi.StatusFAIL, "no scan", "scan it")}
		// What passed has nothing to do, whatever its tenets say
		passed := result("passed", papi.StatusPASS)
		passed.EvalResults = []*papi.EvalResult{tenet(papi.StatusFAIL, "ignored", "not this")}

		return &papi.ResultGroup{
			Status: papi.StatusFAIL,
			Error:  &papi.Error{Message: "one of the blocks failed"},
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
				{Id: "second", Status: papi.StatusFAIL, Results: []*papi.Result{other}},
				{Id: "third", Status: papi.StatusPASS, Results: []*papi.Result{passed}},
			},
		}
	}

	// With no guidance of their own, a block tells that of its policies
	// and a group that of its blocks
	assessments := FromResultGroup(build())
	require.Equal(t, []string{"FW-G group FAIL", "FW-B block FAIL", "FW-P alt-1 FAIL"}, labels(assessments))
	require.Equal(t, []string{"attest it", "publish an sbom", "scan it"}, assessments[0].Guidance)
	require.Equal(t, []string{"attest it", "publish an sbom"}, assessments[1].Guidance)
	require.Equal(t, []string{"attest it", "publish an sbom"}, assessments[2].Guidance)

	// The guidance the evaluation wrote for a block is the one told, of
	// the block and in its group
	group := build()
	group.EvalResults[0].Error.Guidance = "publish any one of two"
	assessments = FromResultGroup(group)
	require.Equal(t, []string{"publish any one of two", "scan it"}, assessments[0].Guidance)
	require.Equal(t, []string{"publish any one of two"}, assessments[1].Guidance)
	require.Equal(t, []string{"attest it", "publish an sbom"}, assessments[2].Guidance)

	// And that of the group stands for all of it
	group.Error.Guidance = "publish what the group needs"
	assessments = FromResultGroup(group)
	require.Equal(t, []string{"publish what the group needs"}, assessments[0].Guidance)
	require.Equal(t, []string{"publish any one of two"}, assessments[1].Guidance)

	// A group that passed has nothing to do
	group.Status = papi.StatusPASS
	require.Empty(t, FromResultGroup(group)[0].Guidance)

	// Nothing is made up when the results give no guidance
	plain := result("plain", papi.StatusFAIL, ctl("FW", "", "P", ""))
	plain.EvalResults = []*papi.EvalResult{tenet(papi.StatusFAIL, "it failed", "")}
	require.Empty(t, FromResult(plain)[0].Guidance)
}

// What a policy was evaluated on is the evidence of its assessments, and
// what it is and where it was read from, its policy.
func TestEvidenceAndPolicy(t *testing.T) {
	t.Parallel()
	provenance := &papi.StatementRef{
		Type:        "https://slsa.dev/provenance/v1",
		Attestation: &intoto.ResourceDescriptor{Uri: "file:prov.intoto.json", Digest: map[string]string{"sha256": "aa"}},
		Identities:  []*sapi.Identity{{Sigstore: &sapi.IdentitySigstore{Issuer: "https://accounts.example.com", Identity: "ci@example.com"}}},
	}
	sbom := &papi.StatementRef{
		Type:        "https://spdx.dev/Document",
		Attestation: &intoto.ResourceDescriptor{Digest: map[string]string{"sha256": "bb"}},
	}
	first := result("first", papi.StatusPASS, ctl("FW", "", "A", ""), ctl("FW", "", "B", ""))
	first.Policy.Location = &intoto.ResourceDescriptor{Uri: "git+https://github.com/example/policies#first.json"}
	first.Meta.Origin = &intoto.ResourceDescriptor{Name: "first", Digest: map[string]string{"sha256": "f00d"}}
	first.EvalResults = []*papi.EvalResult{
		{Status: papi.StatusPASS, Statements: []*papi.StatementRef{provenance}},
		// The same attestation read by another tenet is told once
		{Status: papi.StatusPASS, Statements: []*papi.StatementRef{provenance, sbom}},
	}

	assessments := FromResult(first)
	require.Len(t, assessments, 2)
	for _, e := range assessments {
		require.True(t, proto.Equal(&intoto.ResourceDescriptor{
			Name:   "first",
			Uri:    "git+https://github.com/example/policies#first.json",
			Digest: map[string]string{"sha256": "f00d"},
		}, e.GetPolicy()), e.GetPolicy())
		require.Len(t, e.GetEvidence(), 2)
		require.True(t, proto.Equal(&v0.Attestation{
			Attestation:   provenance.GetAttestation(),
			PredicateType: "https://slsa.dev/provenance/v1",
			Signers:       []string{"sigstore::https://accounts.example.com::ci@example.com"},
		}, e.GetEvidence()[0]), e.GetEvidence()[0])
		require.Equal(t, "https://spdx.dev/Document", e.GetEvidence()[1].GetPredicateType())
		require.Empty(t, e.GetEvidence()[1].GetSigners())
		require.False(t, e.GetInconclusive())
	}
	require.NotSame(t, provenance.GetAttestation(), assessments[0].GetEvidence()[0].GetAttestation())

	// With no reference, the policy is where its origin says
	first.Policy.Location = nil
	first.Meta.Origin.Uri = "file:first.json"
	require.Equal(t, "file:first.json", FromResult(first)[0].GetPolicy().GetUri())

	// A group and its blocks are evaluated on what their policies were
	second := result("second", papi.StatusPASS)
	second.EvalResults = []*papi.EvalResult{{Status: papi.StatusPASS, Statements: []*papi.StatementRef{sbom}}}
	group := &papi.ResultGroup{
		Status: papi.StatusPASS,
		Group:  &papi.PolicyGroupRef{Id: "group", Location: &intoto.ResourceDescriptor{Uri: "file:group.json"}},
		Meta:   &papi.PolicyGroupMeta{Controls: []*papi.Control{ctl("FW", "", "G", "")}},
		EvalResults: []*papi.BlockEvalResult{
			{
				Id: "block", Status: papi.StatusPASS, Results: []*papi.Result{first},
				Meta: &papi.PolicyBlockMeta{Controls: []*papi.Control{ctl("FW", "", "K", "")}},
			},
			{Id: "other", Status: papi.StatusPASS, Results: []*papi.Result{second}},
		},
	}
	assessments = FromResultGroup(group)
	require.Equal(t, []string{"FW-G group PASS", "FW-K block PASS", "FW-A first PASS", "FW-B first PASS"}, labels(assessments))
	require.Equal(t, "file:group.json", assessments[0].GetPolicy().GetUri())
	require.Len(t, assessments[0].GetEvidence(), 2)
	require.Empty(t, assessments[1].GetPolicy().GetUri(), "a block is read from nowhere of its own")
	require.Len(t, assessments[1].GetEvidence(), 2)

	// Nothing is made up when the results say nothing
	plain := FromResult(result("plain", papi.StatusPASS, ctl("FW", "", "P", "")))
	require.True(t, proto.Equal(&intoto.ResourceDescriptor{Name: "plain"}, plain[0].GetPolicy()))
	require.Empty(t, plain[0].GetEvidence())
}

// A failure for lack of the attestations to evaluate is told from one of
// what they say.
func TestInconclusive(t *testing.T) {
	t.Parallel()
	missing := &papi.EvalResult{Status: papi.StatusFAIL, Error: &papi.Error{Message: papi.MessageMissingAttestations}}
	failed := &papi.EvalResult{Status: papi.StatusFAIL, Error: &papi.Error{Message: "wrong builder"}}
	passed := &papi.EvalResult{Status: papi.StatusPASS}

	for _, tc := range []struct {
		name   string
		status string
		tenets []*papi.EvalResult
		expect bool
	}{
		{"missing", papi.StatusFAIL, []*papi.EvalResult{missing}, true},
		{"missing-and-passed", papi.StatusFAIL, []*papi.EvalResult{passed, missing}, true},
		{"missing-unenforced", papi.StatusSOFTFAIL, []*papi.EvalResult{missing}, true},
		// One tenet that did read its attestations and failed settles it
		{"missing-and-failed", papi.StatusFAIL, []*papi.EvalResult{missing, failed}, false},
		{"failed", papi.StatusFAIL, []*papi.EvalResult{failed}, false},
		{"failed-with-no-message", papi.StatusFAIL, []*papi.EvalResult{missing, {Status: papi.StatusFAIL}}, false},
		{"failed-with-no-tenets", papi.StatusFAIL, nil, false},
		{"passed", papi.StatusPASS, []*papi.EvalResult{passed}, false},
		{"skipped", papi.StatusSKIP, []*papi.EvalResult{missing}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := result("p", tc.status, ctl("FW", "", "A", ""))
			r.EvalResults = tc.tenets
			e := FromResult(r)[0]
			require.Equal(t, tc.expect, e.GetInconclusive())
			require.Equal(t, tc.status, e.GetStatus(), "it counts as it ended all the same")
		})
	}

	// A block and a group are inconclusive when all that failed in them is
	waiting := result("waiting", papi.StatusFAIL)
	waiting.EvalResults = []*papi.EvalResult{missing}
	ok := result("ok", papi.StatusPASS)
	ok.EvalResults = []*papi.EvalResult{passed}
	wrong := result("wrong", papi.StatusFAIL)
	wrong.EvalResults = []*papi.EvalResult{failed}
	group := func(results ...*papi.Result) *papi.ResultGroup {
		return &papi.ResultGroup{
			Status: papi.StatusFAIL,
			Group:  &papi.PolicyGroupRef{Id: "group"},
			Meta:   &papi.PolicyGroupMeta{Controls: []*papi.Control{ctl("FW", "", "G", "")}},
			EvalResults: []*papi.BlockEvalResult{{
				Id: "block", Status: papi.StatusFAIL, Results: results,
				Meta: &papi.PolicyBlockMeta{Controls: []*papi.Control{ctl("FW", "", "K", "")}},
			}},
		}
	}
	for _, e := range FromResultGroup(group(waiting, ok)) {
		require.True(t, e.GetInconclusive(), e.Label())
	}
	for _, e := range FromResultGroup(group(waiting, wrong)) {
		require.False(t, e.GetInconclusive(), e.Label())
	}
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
