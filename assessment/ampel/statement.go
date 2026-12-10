// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package ampel

import (
	"errors"
	"fmt"
	"slices"

	"github.com/policylabs/attestation"
	papi "github.com/policylabs/policy/api/v1"

	"github.com/policylabs/compliance"
	"github.com/policylabs/compliance/assessment/internal/describe"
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

// FromEnvelope returns the assessments in the AMPEL results an envelope
// carries. See FromStatement. What is known of the signature is that of
// the envelope when the statement in it says nothing.
func FromEnvelope(envelope attestation.Envelope, opts ...Option) ([]*compliance.Assessment, error) {
	if envelope == nil || envelope.GetStatement() == nil {
		return nil, fmt.Errorf("%w: no statement", ErrNotResults)
	}
	// Before the options given, which have the last word
	opts = append([]Option{WithAttestation(describe.Envelope(envelope))}, opts...)
	return FromStatement(envelope.GetStatement(), opts...)
}

// FromStatement returns the assessments in the AMPEL results a statement
// attests. The statement has to be parsed: its predicate holds the results
// of a policy set, of a policy or of a group.
//
// The assessments record the attestation: its predicate type, where it was
// read from and its digest when the predicate says them, and what is known
// of its signature. Nothing is verified here: the assessments say the
// signature was verified, and by which identities, when whoever read the
// attestation verified it. WithAttestation replaces what is recorded.
func FromStatement(statement attestation.Statement, opts ...Option) ([]*compliance.Assessment, error) {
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

	opts = append([]Option{WithAttestation(describe.Statement(statement))}, opts...)
	return FromResults(results, opts...), nil
}
