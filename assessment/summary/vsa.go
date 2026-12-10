// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package summary

import (
	"fmt"

	vsa "github.com/in-toto/attestation/go/predicates/vsa/v1"
	"github.com/policylabs/attestation"
	"google.golang.org/protobuf/encoding/protojson"
)

// readVSA reads a SLSA verification summary: its labels are the levels
// verified of the subject. Those of its dependencies say nothing of it.
func readVSA(predicate attestation.Predicate) (*summary, error) {
	parsed, ok := predicate.GetParsed().(*vsa.VerificationSummary)
	if !ok || parsed == nil {
		if len(predicate.GetData()) == 0 {
			return nil, fmt.Errorf("%w: the predicate is not parsed and has no data", ErrNotSummary)
		}
		parsed = &vsa.VerificationSummary{}
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(predicate.GetData(), parsed); err != nil {
			return nil, fmt.Errorf("%w: reading the verification summary: %w", ErrNotSummary, err)
		}
	}

	read := &summary{
		verifier: parsed.GetVerifier().GetId(),
		policy:   parsed.GetPolicy().GetUri(),
		listed:   parsed.GetVerifiedLevels(),
	}
	if parsed.GetTimeVerified() != nil {
		read.date = parsed.GetTimeVerified().AsTime()
	}
	return read, nil
}
