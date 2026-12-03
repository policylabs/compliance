// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package ampel

import (
	"testing"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	papi "github.com/policylabs/policy/api/v1"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/stretchr/testify/require"

	"github.com/policylabs/compliance"
)

// fakePredicate is a parsed predicate.
type fakePredicate struct {
	parsed       any
	origin       attestation.Subject
	verification attestation.Verification
}

func (p *fakePredicate) GetType() attestation.PredicateType         { return PredicateTypeResultSet }
func (p *fakePredicate) SetType(attestation.PredicateType) error    { return nil }
func (p *fakePredicate) GetParsed() any                             { return p.parsed }
func (p *fakePredicate) GetData() []byte                            { return nil }
func (p *fakePredicate) GetVerification() attestation.Verification  { return p.verification }
func (p *fakePredicate) GetOrigin() attestation.Subject             { return p.origin }
func (p *fakePredicate) SetOrigin(origin attestation.Subject)       { p.origin = origin }
func (p *fakePredicate) SetVerification(v attestation.Verification) { p.verification = v }

// fakeStatement is a statement with a parsed predicate.
type fakeStatement struct {
	predicateType attestation.PredicateType
	predicate     attestation.Predicate
	verification  attestation.Verification
}

func (s *fakeStatement) GetSubjects() []attestation.Subject          { return nil }
func (s *fakeStatement) GetPredicate() attestation.Predicate         { return s.predicate }
func (s *fakeStatement) GetPredicateType() attestation.PredicateType { return s.predicateType }
func (s *fakeStatement) GetType() string                             { return "https://in-toto.io/Statement/v1" }
func (s *fakeStatement) GetVerification() attestation.Verification   { return s.verification }

// fakeEnvelope is an envelope around a statement.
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

// plainVerification is a verification that is not the signer's.
type plainVerification bool

func (v plainVerification) GetVerified() bool        { return bool(v) }
func (v plainVerification) MatchesIdentity(any) bool { return false }

func signed(verified bool) *sapi.Verification {
	return &sapi.Verification{Signature: &sapi.SignatureVerification{
		Verified: verified,
		Identities: []*sapi.Identity{
			{Sigstore: &sapi.IdentitySigstore{Issuer: "https://accounts.example.com", Identity: "ci@example.com"}},
			{Sigstore: &sapi.IdentitySigstore{Issuer: "https://accounts.example.com", Identity: "ci@example.com"}},
			{},
		},
	}}
}

func statementOf(parsed any) *fakeStatement {
	return &fakeStatement{
		predicateType: PredicateTypeResultSet,
		predicate: &fakePredicate{
			parsed: parsed,
			origin: &intoto.ResourceDescriptor{
				Uri: "file:results.intoto.json", Digest: map[string]string{"sha256": "cafe"},
			},
		},
	}
}

func testSet() *papi.ResultSet {
	return &papi.ResultSet{Results: []*papi.Result{
		result("p", papi.StatusPASS, ctl("FW", "", "A", ""), ctl("FW", "", "B", "")),
	}}
}

func TestFromStatement(t *testing.T) {
	t.Parallel()
	statement := statementOf(testSet())
	statement.verification = signed(true)

	evidence, err := FromStatement(statement)
	require.NoError(t, err)
	require.Equal(t, []string{"FW-A p PASS", "FW-B p PASS"}, labels(evidence))
	require.Equal(t, &compliance.Attestation{
		PredicateType: string(PredicateTypeResultSet),
		URI:           "file:results.intoto.json",
		Digest:        map[string]string{"sha256": "cafe"},
		Verified:      true,
		Signers:       []string{"sigstore::https://accounts.example.com::ci@example.com"},
	}, evidence[0].Attestation)
	require.Same(t, evidence[0].Attestation, evidence[1].Attestation, "one attestation, described once")
}

// The results of a policy and of a group are read from a statement too.
func TestFromStatementKinds(t *testing.T) {
	t.Parallel()
	r := result("p", papi.StatusPASS, ctl("FW", "", "A", ""))
	for name, parsed := range map[string]any{
		"result": r,
		"group":  &papi.ResultGroup{EvalResults: []*papi.BlockEvalResult{{Results: []*papi.Result{r}}}},
	} {
		evidence, err := FromStatement(statementOf(parsed))
		require.NoError(t, err, name)
		require.Equal(t, []string{"FW-A p PASS"}, labels(evidence), name)
	}

	// The options of the readers apply
	evidence, err := FromStatement(statementOf(r), WithFrameworks(frameworkRef("FW", "", definition)))
	require.NoError(t, err)
	require.Equal(t, definition, evidence[0].Framework.URI)
}

func TestVerification(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		statement attestation.Verification
		predicate attestation.Verification
		verified  bool
		signers   int
	}{
		{"unsigned", nil, nil, false, 0},
		{"verified", signed(true), nil, true, 1},
		// Identities of a signature that did not verify signed nothing
		{"not-verified", signed(false), nil, false, 0},
		{"on-the-predicate", nil, signed(true), true, 1},
		{"statement-comes-first", signed(false), signed(true), false, 0},
		{"another-implementation", plainVerification(true), nil, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			statement := statementOf(testSet())
			statement.verification = tc.statement
			pred, ok := statement.predicate.(*fakePredicate)
			require.True(t, ok)
			pred.verification = tc.predicate

			evidence, err := FromStatement(statement)
			require.NoError(t, err)
			require.Equal(t, tc.verified, evidence[0].Attestation.Verified)
			require.Len(t, evidence[0].Attestation.Signers, tc.signers)
		})
	}
}

func TestFromEnvelope(t *testing.T) {
	t.Parallel()

	// What the statement knows of its signature stands
	statement := statementOf(testSet())
	statement.verification = signed(true)
	evidence, err := FromEnvelope(&fakeEnvelope{statement: statement, verification: plainVerification(false)})
	require.NoError(t, err)
	require.True(t, evidence[0].Attestation.Verified)

	// When it knows nothing, the envelope says
	evidence, err = FromEnvelope(&fakeEnvelope{statement: statementOf(testSet()), verification: signed(true)})
	require.NoError(t, err)
	require.True(t, evidence[0].Attestation.Verified)
	require.Len(t, evidence[0].Attestation.Signers, 1)
	require.Equal(t, "file:results.intoto.json", evidence[0].Attestation.URI)

	evidence, err = FromEnvelope(&fakeEnvelope{statement: statementOf(testSet())})
	require.NoError(t, err)
	require.False(t, evidence[0].Attestation.Verified)

	_, err = FromEnvelope(nil)
	require.ErrorIs(t, err, ErrNotResults)
	_, err = FromEnvelope(&fakeEnvelope{})
	require.ErrorIs(t, err, ErrNotResults)
}

// The attestation recorded can be replaced.
func TestFromStatementWithAttestation(t *testing.T) {
	t.Parallel()
	mine := &compliance.Attestation{URI: "https://example.com/results.json", Verified: true}
	evidence, err := FromStatement(statementOf(testSet()), WithAttestation(mine))
	require.NoError(t, err)
	require.Same(t, mine, evidence[0].Attestation)

	evidence, err = FromEnvelope(
		&fakeEnvelope{statement: statementOf(testSet()), verification: signed(true)},
		WithAttestation(mine),
	)
	require.NoError(t, err)
	require.Same(t, mine, evidence[0].Attestation)
}

func TestFromStatementErrors(t *testing.T) {
	t.Parallel()
	_, err := FromStatement(nil)
	require.ErrorIs(t, err, ErrNotResults)

	_, err = FromStatement(&fakeStatement{})
	require.ErrorIs(t, err, ErrNotResults)

	// Not parsed, or parsed as something else
	for name, parsed := range map[string]any{
		"not-parsed": nil,
		"a-map":      map[string]any{"status": "PASS"},
		"a-policy":   &papi.Policy{},
	} {
		_, err = FromStatement(statementOf(parsed))
		require.ErrorIs(t, err, ErrNotResults, name)
	}
}

func TestIsResults(t *testing.T) {
	t.Parallel()
	for _, pt := range PredicateTypes {
		require.True(t, IsResults(&fakeStatement{predicateType: pt}), pt)
	}
	require.False(t, IsResults(&fakeStatement{predicateType: "https://slsa.dev/verification_summary/v1"}))
	require.False(t, IsResults(nil))
}
