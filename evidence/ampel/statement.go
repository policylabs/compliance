// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package ampel

import (
	"errors"
	"fmt"
	"slices"

	"github.com/policylabs/attestation"
	papi "github.com/policylabs/policy/api/v1"
	sapi "github.com/policylabs/signer/api/v1"

	"github.com/policylabs/compliance"
)

// The predicate types of the attestations AMPEL writes its evaluation
// results in.
const (
	// PredicateTypeResultSet is the type of the results of a policy
	// set, which is what AMPEL attests.
	PredicateTypeResultSet attestation.PredicateType = "https://carabiner.dev/ampel/resultset/v0"

	// PredicateTypeResult is the type of the results of a single policy.
	PredicateTypeResult attestation.PredicateType = "https://carabiner.dev/ampel/result/v0"

	// PredicateTypeResultsLegacy is the type early versions of AMPEL
	// attested their results with.
	PredicateTypeResultsLegacy attestation.PredicateType = "https://carabiner.dev/ampel/results/v0.0.1"
)

// PredicateTypes are the predicate types of AMPEL results attestations, to
// ask a source of attestations for them.
var PredicateTypes = []attestation.PredicateType{
	PredicateTypeResultSet, PredicateTypeResult, PredicateTypeResultsLegacy,
}

// ErrNotResults is the error of an attestation whose predicate is not
// AMPEL evaluation results.
var ErrNotResults = errors.New("not an attestation of AMPEL results")

// IsResults reports if a statement is an attestation of AMPEL results, by
// its predicate type.
func IsResults(statement attestation.Statement) bool {
	return statement != nil && slices.Contains(PredicateTypes, statement.GetPredicateType())
}

// FromEnvelope returns the evidence in the AMPEL results an envelope
// carries. See FromStatement. What is known of the signature is that of
// the envelope when the statement in it says nothing.
func FromEnvelope(envelope attestation.Envelope, opts ...Option) ([]*compliance.Evidence, error) {
	if envelope == nil || envelope.GetStatement() == nil {
		return nil, fmt.Errorf("%w: no statement", ErrNotResults)
	}
	statement := envelope.GetStatement()
	if statement.GetVerification() == nil && envelope.GetVerification() != nil {
		att := describe(statement)
		verification(att, envelope.GetVerification())
		// Before the options given, which have the last word
		opts = append([]Option{WithAttestation(att)}, opts...)
	}
	return FromStatement(statement, opts...)
}

// FromStatement returns the evidence in the AMPEL results a statement
// attests. The statement has to be parsed: its predicate holds the results
// of a policy set, of a policy or of a group.
//
// The evidence records the attestation: its predicate type, where it was
// read from and its digest when the predicate says them, and what is known
// of its signature. Nothing is verified here: the evidence says the
// signature was verified, and by which identities, when whoever read the
// attestation verified it. WithAttestation replaces what is recorded.
func FromStatement(statement attestation.Statement, opts ...Option) ([]*compliance.Evidence, error) {
	if statement == nil || statement.GetPredicate() == nil {
		return nil, fmt.Errorf("%w: no predicate", ErrNotResults)
	}
	results, ok := statement.GetPredicate().GetParsed().(papi.Results)
	if !ok {
		return nil, fmt.Errorf(
			"%w: the predicate, of type %q, is parsed as %T",
			ErrNotResults, statement.GetPredicateType(), statement.GetPredicate().GetParsed(),
		)
	}
	switch results.(type) {
	case *papi.ResultSet, *papi.Result, *papi.ResultGroup:
	default:
		return nil, fmt.Errorf("%w: results of an unknown kind, %T", ErrNotResults, results)
	}

	opts = append([]Option{WithAttestation(describe(statement))}, opts...)
	return FromResults(results, opts...), nil
}

// describe returns what a statement says of the attestation it is.
func describe(statement attestation.Statement) *compliance.Attestation {
	att := &compliance.Attestation{
		PredicateType: string(statement.GetPredicateType()),
	}
	predicate := statement.GetPredicate()
	if origin := predicate.GetOrigin(); origin != nil {
		att.URI = origin.GetUri()
		att.Digest = origin.GetDigest()
	}

	// The statement knows of its signature when it was read from a
	// signed envelope. The predicate may have been told on its own.
	if v := statement.GetVerification(); v != nil {
		verification(att, v)
	} else if v := predicate.GetVerification(); v != nil {
		verification(att, v)
	}
	return att
}

// verification records in an attestation what a verification found.
func verification(att *compliance.Attestation, v attestation.Verification) {
	att.Verified = v.GetVerified()
	if !att.Verified {
		return
	}
	sv, ok := v.(*sapi.Verification)
	if !ok {
		return
	}
	for _, identity := range sv.GetSignature().GetIdentities() {
		if principal := identity.Principal(); principal != "" && !slices.Contains(att.Signers, principal) {
			att.Signers = append(att.Signers, principal)
		}
	}
}
