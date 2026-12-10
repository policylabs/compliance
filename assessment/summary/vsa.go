// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package summary

import (
	"fmt"
	"maps"

	vsa "github.com/in-toto/attestation/go/predicates/vsa/v1"
	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"google.golang.org/protobuf/encoding/protojson"

	v0 "github.com/policylabs/compliance/api/v0"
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
		verifier:     parsed.GetVerifier().GetId(),
		policy:       parsed.GetPolicy().GetUri(),
		policyDigest: parsed.GetPolicy().GetDigest(),
		listed:       parsed.GetVerifiedLevels(),
	}
	// A summary says where its inputs are and their digests, not what
	// they are nor who signed them
	for _, input := range parsed.GetInputAttestations() {
		read.inputs = append(read.inputs, &v0.Attestation{
			Attestation: &intoto.ResourceDescriptor{Uri: input.GetUri(), Digest: maps.Clone(input.GetDigest())},
		})
	}
	if parsed.GetTimeVerified() != nil {
		read.date = parsed.GetTimeVerified().AsTime()
	}
	return read, nil
}
