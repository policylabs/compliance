// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package summary

import (
	"testing"
	"time"

	svr "github.com/in-toto/attestation/go/predicates/svr/v01"
	vsa "github.com/in-toto/attestation/go/predicates/vsa/v1"
	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/policylabs/compliance"
	v0 "github.com/policylabs/compliance/api/v0"
)

// A VSA and an SVR as AMPEL writes them.
const (
	vsaJSON = `{
  "verifier": {"id": "https://carabiner.dev/ampel@v1"},
  "timeVerified": "2026-12-01T10:00:00Z",
  "resourceUri": "git+https://github.com/example/app",
  "policy": {"uri": "git+https://github.com/example/policies#set.json"},
  "inputAttestations": [{"uri": "file:a.intoto.json", "digest": {"sha256": "beef"}}],
  "verificationResult": "FAILED",
  "verifiedLevels": ["OSPS_AC_03", "SLSA_BUILD_LEVEL_3", "OSPS_AC_03", " ", "FAILED"],
  "dependencyLevels": {"OSPS_BR_01": 2},
  "slsaVersion": "1.1",
  "somethingNew": true
}`

	svrJSON = `{
  "verifier": {
    "id": "https://carabiner.dev/ampel@v1",
    "policy": {"uri": "git+https://github.com/example/policies#set.json", "digest": {"sha256": "f00d"}}
  },
  "timeCreated": "2026-12-01T10:00:00Z",
  "properties": ["OSPS_AC_03", "OSPS_BR_01"]
}`

	source = "https://carabiner.dev/ampel@v1 git+https://github.com/example/policies#set.json"
)

var verified = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

type fakePredicate struct {
	parsed any
	data   string
	origin attestation.Subject
}

func (p *fakePredicate) GetType() attestation.PredicateType        { return "" }
func (p *fakePredicate) SetType(attestation.PredicateType) error   { return nil }
func (p *fakePredicate) GetParsed() any                            { return p.parsed }
func (p *fakePredicate) GetData() []byte                           { return []byte(p.data) }
func (p *fakePredicate) GetVerification() attestation.Verification { return nil }
func (p *fakePredicate) GetOrigin() attestation.Subject            { return p.origin }
func (p *fakePredicate) SetOrigin(attestation.Subject)             {}
func (p *fakePredicate) SetVerification(attestation.Verification)  {}

type fakeStatement struct {
	predicateType attestation.PredicateType
	predicate     attestation.Predicate
	subjects      []attestation.Subject
	verification  attestation.Verification
}

func (s *fakeStatement) GetSubjects() []attestation.Subject          { return s.subjects }
func (s *fakeStatement) GetPredicate() attestation.Predicate         { return s.predicate }
func (s *fakeStatement) GetPredicateType() attestation.PredicateType { return s.predicateType }
func (s *fakeStatement) GetType() string                             { return "https://in-toto.io/Statement/v1" }
func (s *fakeStatement) GetVerification() attestation.Verification   { return s.verification }

type fakeEnvelope struct {
	statement    attestation.Statement
	verification attestation.Verification
}

func (e *fakeEnvelope) GetStatement() attestation.Statement       { return e.statement }
func (e *fakeEnvelope) GetPredicate() attestation.Predicate       { return e.statement.GetPredicate() }
func (e *fakeEnvelope) GetSignatures() []attestation.Signature    { return nil }
func (e *fakeEnvelope) GetCertificate() attestation.Certificate   { return nil }
func (e *fakeEnvelope) GetVerification() attestation.Verification { return e.verification }
func (e *fakeEnvelope) Verify(...any) error                       { return nil }

func signed() *sapi.Verification {
	return &sapi.Verification{Signature: &sapi.SignatureVerification{
		Verified: true,
		Identities: []*sapi.Identity{
			{Sigstore: &sapi.IdentitySigstore{Issuer: "https://accounts.example.com", Identity: "ci@example.com"}},
		},
	}}
}

// statementOf returns a statement on one subject with a predicate of a
// type, parsed or as data.
func statementOf(pt attestation.PredicateType, parsed any, data string) *fakeStatement {
	return &fakeStatement{
		predicateType: pt,
		predicate: &fakePredicate{
			parsed: parsed, data: data,
			origin: &intoto.ResourceDescriptor{Uri: "file:summary.intoto.json", Digest: map[string]string{"sha256": "cafe"}},
		},
		subjects: []attestation.Subject{
			&intoto.ResourceDescriptor{Name: "app", Digest: map[string]string{"sha256": "aaa"}},
		},
	}
}

func labels(assessments []*compliance.Assessment) []string {
	ret := make([]string, 0, len(assessments))
	for _, e := range assessments {
		ret = append(ret, e.Label())
	}
	return ret
}

func TestFromVSA(t *testing.T) {
	t.Parallel()
	parsed := &vsa.VerificationSummary{
		Verifier:           &vsa.VerificationSummary_Verifier{Id: "https://carabiner.dev/ampel@v1"},
		TimeVerified:       timestamppb.New(verified),
		Policy:             &vsa.VerificationSummary_Policy{Uri: "git+https://github.com/example/policies#set.json"},
		VerificationResult: "PASSED",
		VerifiedLevels:     []string{"OSPS_AC_03", "SLSA_BUILD_LEVEL_3"},
		DependencyLevels:   map[string]uint64{"OSPS_BR_01": 2},
	}
	for name, statement := range map[string]*fakeStatement{
		// As the collector parses it, and from its JSON. The levels
		// of a verification that failed are assessments all the same, and
		// those of the dependencies never are
		"parsed": statementOf(PredicateTypeVSA, parsed, ""),
		"data":   statementOf(PredicateTypeVSA, nil, vsaJSON),
		"a-map":  statementOf(PredicateTypeVSA, map[string]any{}, vsaJSON),
	} {
		assessments, err := FromStatement(statement)
		require.NoError(t, err, name)
		require.Equal(t, []string{"OSPS_AC_03", "SLSA_BUILD_LEVEL_3"}, labels(assessments), name)
		for _, e := range assessments {
			require.Equal(t, compliance.StatusPass, e.GetStatus(), name)
			require.Equal(t, source, e.GetPolicy().GetName(), name)
			require.Equal(t, verified, e.GetTime().AsTime(), name)
			require.Equal(t, &compliance.Subject{Name: "app", Digest: map[string]string{"sha256": "aaa"}}, e.Subject, name)
			require.Equal(t, compliance.FrameworkRef{}, e.Framework, name)
			require.True(t, proto.Equal(&v0.Attestation{
				Attestation: &intoto.ResourceDescriptor{
					Uri:    "file:summary.intoto.json",
					Digest: map[string]string{"sha256": "cafe"},
				},
				PredicateType: string(PredicateTypeVSA),
			}, e.Source), name)
			require.Equal(t, "git+https://github.com/example/policies#set.json", e.GetPolicy().GetUri(), name)
		}
	}

	// The inputs of a summary are the evidence of what it lists: where
	// they are and their digests, which is all a summary says of them
	assessments, err := FromStatement(statementOf(PredicateTypeVSA, nil, vsaJSON))
	require.NoError(t, err)
	require.Len(t, assessments[0].GetEvidence(), 1)
	require.True(t, proto.Equal(&v0.Attestation{
		Attestation: &intoto.ResourceDescriptor{Uri: "file:a.intoto.json", Digest: map[string]string{"sha256": "beef"}},
	}, assessments[0].GetEvidence()[0]))
}

func TestFromSVR(t *testing.T) {
	t.Parallel()
	assessments, err := FromStatement(statementOf(PredicateTypeSVR, nil, svrJSON))
	require.NoError(t, err)
	require.Equal(t, []string{"OSPS_AC_03", "OSPS_BR_01"}, labels(assessments))
	require.Equal(t, source, assessments[0].GetPolicy().GetName())
	require.Equal(t, verified, assessments[0].GetTime().AsTime())
	require.Equal(t, string(PredicateTypeSVR), assessments[0].Source.GetPredicateType())
	require.Equal(t, map[string]string{"sha256": "f00d"}, assessments[0].GetPolicy().GetDigest())
	require.Empty(t, assessments[0].GetEvidence(), "a result lists no inputs")

	// Parsed, its policy can be anything: with none, the verifier names
	// the verification
	parsed := &svr.SimpleVerificationResult{
		Verifier:    &svr.SimpleVerificationResult_Verifier{Id: "https://carabiner.dev/ampel@v1"},
		TimeCreated: timestamppb.New(verified),
		Properties:  []string{"OSPS_AC_03"},
	}
	assessments, err = FromStatement(statementOf(PredicateTypeSVR, parsed, ""))
	require.NoError(t, err)
	require.Equal(t, []string{"OSPS_AC_03"}, labels(assessments))
	require.Equal(t, "https://carabiner.dev/ampel@v1", assessments[0].GetPolicy().GetName())
	require.Equal(t, verified, assessments[0].GetTime().AsTime())

	// And it is read when it is the descriptor AMPEL writes
	policy, err := anypb.New(&intoto.ResourceDescriptor{
		Uri: "git+https://github.com/example/policies#set.json", Digest: map[string]string{"sha256": "f00d"},
	})
	require.NoError(t, err)
	parsed.Verifier.Policy = policy
	assessments, err = FromStatement(statementOf(PredicateTypeSVR, parsed, ""))
	require.NoError(t, err)
	require.Equal(t, source, assessments[0].GetPolicy().GetName())
	require.Equal(t, map[string]string{"sha256": "f00d"}, assessments[0].GetPolicy().GetDigest())

	// Anything else is not
	parsed.Verifier.Policy, err = anypb.New(timestamppb.New(verified))
	require.NoError(t, err)
	assessments, err = FromStatement(statementOf(PredicateTypeSVR, parsed, ""))
	require.NoError(t, err)
	require.Equal(t, "https://carabiner.dev/ampel@v1", assessments[0].GetPolicy().GetName())
}

// There is an assessment of each subject of the statement.
func TestSubjects(t *testing.T) {
	t.Parallel()
	statement := statementOf(PredicateTypeSVR, nil, svrJSON)
	statement.subjects = append(statement.subjects,
		&intoto.ResourceDescriptor{Name: "lib", Digest: map[string]string{"sha256": "bbb"}},
	)
	assessments, err := FromStatement(statement)
	require.NoError(t, err)
	require.Len(t, assessments, 4)
	require.Equal(t, []string{"app", "lib", "app", "lib"}, []string{
		assessments[0].Subject.Name, assessments[1].Subject.Name, assessments[2].Subject.Name, assessments[3].Subject.Name,
	})

	statement.subjects = nil
	assessments, err = FromStatement(statement)
	require.NoError(t, err)
	require.Len(t, assessments, 2)
	require.Nil(t, assessments[0].Subject)
}

func TestAttestation(t *testing.T) {
	t.Parallel()
	statement := statementOf(PredicateTypeVSA, nil, vsaJSON)
	statement.verification = signed()
	assessments, err := FromStatement(statement)
	require.NoError(t, err)
	require.True(t, assessments[0].Verified())
	require.Equal(t, []string{"sigstore::https://accounts.example.com::ci@example.com"}, assessments[0].Source.GetSigners())
	require.Same(t, assessments[0].Source, assessments[1].Source)

	// The envelope says when the statement knows nothing
	assessments, err = FromEnvelope(&fakeEnvelope{
		statement: statementOf(PredicateTypeVSA, nil, vsaJSON), verification: signed(),
	})
	require.NoError(t, err)
	require.True(t, assessments[0].Verified())
	require.Len(t, assessments[0].Source.GetSigners(), 1)

	// And the caller has the last word
	mine := &v0.Attestation{Attestation: &intoto.ResourceDescriptor{Uri: "https://example.com/vsa.json"}}
	assessments, err = FromEnvelope(
		&fakeEnvelope{statement: statementOf(PredicateTypeVSA, nil, vsaJSON), verification: signed()},
		WithAttestation(mine),
	)
	require.NoError(t, err)
	require.Same(t, mine, assessments[0].Source)
}

func TestErrors(t *testing.T) {
	t.Parallel()
	for name, statement := range map[string]attestation.Statement{
		"no-predicate":  &fakeStatement{predicateType: PredicateTypeVSA},
		"another-type":  statementOf("https://slsa.dev/provenance/v1", nil, vsaJSON),
		"vsa-no-data":   statementOf(PredicateTypeVSA, nil, ""),
		"svr-no-data":   statementOf(PredicateTypeSVR, nil, ""),
		"vsa-not-json":  statementOf(PredicateTypeVSA, nil, "levels"),
		"svr-not-json":  statementOf(PredicateTypeSVR, nil, "[1]"),
		"vsa-bad-types": statementOf(PredicateTypeVSA, nil, `{"verifiedLevels": "OSPS_AC_03"}`),
	} {
		_, err := FromStatement(statement)
		require.ErrorIs(t, err, ErrNotSummary, name)
	}
	_, err := FromStatement(nil)
	require.ErrorIs(t, err, ErrNotSummary)
	_, err = FromEnvelope(nil)
	require.ErrorIs(t, err, ErrNotSummary)
	_, err = FromEnvelope(&fakeEnvelope{})
	require.ErrorIs(t, err, ErrNotSummary)

	// A summary that lists nothing is one with no assessments
	assessments, err := FromStatement(statementOf(PredicateTypeVSA, nil, `{"verificationResult": "FAILED"}`))
	require.NoError(t, err)
	require.Empty(t, assessments)
}

func TestIsSummary(t *testing.T) {
	t.Parallel()
	for _, pt := range PredicateTypes {
		require.True(t, IsSummary(&fakeStatement{predicateType: pt}), pt)
	}
	require.False(t, IsSummary(&fakeStatement{predicateType: "https://carabiner.dev/ampel/resultset/v0"}))
	require.False(t, IsSummary(nil))
}

// The labels meet a framework by the id of its controls, and count for
// the items of each.
func TestCheck(t *testing.T) {
	t.Parallel()
	fw := &compliance.Framework{
		ID: "osps-baseline",
		Controls: []*compliance.Control{
			{ID: "OSPS-AC-03", Items: []*compliance.Item{{ID: "OSPS-AC-03.01"}, {ID: "OSPS-AC-03.02"}}},
			{ID: "OSPS-BR-01", Items: []*compliance.Item{{ID: "OSPS-BR-01.01"}}},
		},
	}
	assessments, err := FromStatement(statementOf(PredicateTypeVSA, nil, vsaJSON))
	require.NoError(t, err)

	report, err := compliance.Check(fw, assessments, &compliance.Options{
		Subject: &compliance.Subject{Digest: map[string]string{"sha256": "aaa"}},
	})
	require.NoError(t, err)
	require.Equal(t, compliance.StatusIncomplete, report.Status)
	require.Equal(t, compliance.StatusPass, report.Controls[0].Status)
	require.True(t, report.Controls[0].Items[1].Inherited)
	require.Equal(t, compliance.StatusNotEvaluated, report.Controls[1].Status)
	require.Equal(t, []string{"SLSA_BUILD_LEVEL_3"}, labels(report.Unmatched))

	more, err := FromStatement(statementOf(PredicateTypeSVR, nil, svrJSON))
	require.NoError(t, err)
	report, err = compliance.Check(fw, append(assessments, more...), nil)
	require.NoError(t, err)
	require.Equal(t, compliance.StatusPass, report.Status)
	require.Len(t, report.Superseded, 1, "the two summaries are of the same verification")
}
