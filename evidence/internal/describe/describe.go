// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

// Package describe tells what an attestation says of itself, for the
// evidence read from it to record.
package describe

import (
	"maps"
	"slices"

	"github.com/policylabs/attestation"
	sapi "github.com/policylabs/signer/api/v1"

	"github.com/policylabs/compliance"
)

// Envelope returns what an envelope says of the attestation it carries:
// what its statement says, with what the envelope knows of the signature
// when the statement says nothing of it.
func Envelope(envelope attestation.Envelope) *compliance.Attestation {
	statement := envelope.GetStatement()
	att := Statement(statement)
	if statement.GetVerification() == nil && envelope.GetVerification() != nil {
		verification(att, envelope.GetVerification())
	}
	return att
}

// Statement returns what a statement says of the attestation it is: its
// predicate type, where it was read from and its digest when the predicate
// says them, and what is known of its signature. Nothing is verified.
func Statement(statement attestation.Statement) *compliance.Attestation {
	att := &compliance.Attestation{
		PredicateType: string(statement.GetPredicateType()),
	}
	predicate := statement.GetPredicate()
	if predicate == nil {
		return att
	}
	if origin := predicate.GetOrigin(); origin != nil {
		att.URI = origin.GetUri()
		att.Digest = maps.Clone(origin.GetDigest())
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

// Subject returns a subject of a statement as evidence records it.
func Subject(subject attestation.Subject) *compliance.Subject {
	if subject == nil {
		return nil
	}
	return &compliance.Subject{
		Name:   subject.GetName(),
		URI:    subject.GetUri(),
		Digest: maps.Clone(subject.GetDigest()),
	}
}

// verification records in an attestation what a verification found. The
// identities of a signature that did not verify signed nothing.
func verification(att *compliance.Attestation, v attestation.Verification) {
	att.Verified = v.GetVerified()
	att.Signers = nil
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
