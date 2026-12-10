// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package summary

import (
	"encoding/json"
	"fmt"
	"time"

	svr "github.com/in-toto/attestation/go/predicates/svr/v01"
	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
)

// svrDocument is what is read of the JSON of a simple verification result.
// The policy in it is a resource descriptor written with no type, which
// the protobuf reader of the predicate does not take.
type svrDocument struct {
	Verifier struct {
		ID     string `json:"id"`
		Policy struct {
			URI    string            `json:"uri"`
			Digest map[string]string `json:"digest"`
		} `json:"policy"`
	} `json:"verifier"`
	TimeCreated *time.Time `json:"timeCreated"`
	Properties  []string   `json:"properties"`
}

// readSVR reads an in-toto simple verification result: its labels are the
// properties verified of the subject.
func readSVR(predicate attestation.Predicate) (*summary, error) {
	if parsed, ok := predicate.GetParsed().(*svr.SimpleVerificationResult); ok && parsed != nil {
		read := &summary{
			verifier: parsed.GetVerifier().GetId(),
			listed:   parsed.GetProperties(),
		}
		// The policy of a result can be anything: it is read when it is
		// the descriptor AMPEL writes
		policy := &intoto.ResourceDescriptor{}
		if parsed.GetVerifier().GetPolicy().UnmarshalTo(policy) == nil {
			read.policy, read.policyDigest = policy.GetUri(), policy.GetDigest()
		}
		if parsed.GetTimeCreated() != nil {
			read.date = parsed.GetTimeCreated().AsTime()
		}
		return read, nil
	}

	if len(predicate.GetData()) == 0 {
		return nil, fmt.Errorf("%w: the predicate is not parsed and has no data", ErrNotSummary)
	}
	doc := &svrDocument{}
	if err := json.Unmarshal(predicate.GetData(), doc); err != nil {
		return nil, fmt.Errorf("%w: reading the simple verification result: %w", ErrNotSummary, err)
	}
	read := &summary{
		verifier:     doc.Verifier.ID,
		policy:       doc.Verifier.Policy.URI,
		policyDigest: doc.Verifier.Policy.Digest,
		listed:       doc.Properties,
	}
	if doc.TimeCreated != nil {
		read.date = *doc.TimeCreated
	}
	return read, nil
}
