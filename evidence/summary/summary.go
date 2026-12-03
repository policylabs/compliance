// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

// Package summary reads compliance evidence from the attestations that
// summarize a verification: SLSA verification summaries (VSA) and in-toto
// simple verification results (SVR).
//
// A summary lists labels of what its verifier found true of the subject:
// the verified levels of a VSA, the properties of an SVR. AMPEL writes in
// them the controls that passed (OSPS_AC_03, SLSA_BUILD_LEVEL_3). Each
// label is evidence that a control passed, and that is all a summary can
// say:
//
//   - it never tells a failure. A control that is not listed may have
//     failed or not been evaluated at all, so a later summary that stops
//     listing a control does not replace an earlier one that did;
//   - a label names a control as a whole, never one of its requirements;
//   - it does not say which framework the control is of. The evidence is
//     matched to a framework by the label alone, which has to be the id of
//     the control in full.
//
// The labels of a summary are evidence whatever its overall result: a
// verification that failed still verified the levels it lists.
package summary

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/policylabs/attestation"

	"github.com/policylabs/compliance"
	"github.com/policylabs/compliance/evidence/internal/describe"
)

// The predicate types of the summaries read.
const (
	// PredicateTypeVSA is the type of a SLSA verification summary.
	PredicateTypeVSA attestation.PredicateType = "https://slsa.dev/verification_summary/v1"

	// PredicateTypeSVR is the type of an in-toto simple verification
	// result.
	PredicateTypeSVR attestation.PredicateType = "https://in-toto.io/attestation/svr/v0.1"
)

// PredicateTypes are the predicate types of the summaries read, to ask a
// source of attestations for them.
var PredicateTypes = []attestation.PredicateType{PredicateTypeVSA, PredicateTypeSVR}

// ErrNotSummary is the error of an attestation that is not a summary this
// package reads, or whose predicate cannot be read as one.
var ErrNotSummary = errors.New("not a verification summary")

// labelFailed is the label a VSA lists in place of the levels when the
// verification failed. It is no control.
const labelFailed = "FAILED"

// Option is an option of the readers of evidence.
type Option func(*options)

type options struct {
	attestation *compliance.Attestation
}

// WithAttestation records the attestation the evidence was read from, in
// place of what the statement says of itself.
func WithAttestation(att *compliance.Attestation) Option {
	return func(o *options) {
		o.attestation = att
	}
}

// IsSummary reports if a statement is a summary this package reads, by its
// predicate type.
func IsSummary(statement attestation.Statement) bool {
	return statement != nil && slices.Contains(PredicateTypes, statement.GetPredicateType())
}

// FromEnvelope returns the evidence in the summary an envelope carries.
// See FromStatement. What is known of the signature is that of the
// envelope when the statement in it says nothing.
func FromEnvelope(envelope attestation.Envelope, opts ...Option) ([]*compliance.Evidence, error) {
	if envelope == nil || envelope.GetStatement() == nil {
		return nil, fmt.Errorf("%w: no statement", ErrNotSummary)
	}
	// Before the options given, which have the last word
	opts = append([]Option{WithAttestation(describe.Envelope(envelope))}, opts...)
	return FromStatement(envelope.GetStatement(), opts...)
}

// FromStatement returns the evidence in a summary: one that a control
// passed for each label it lists and each subject of the statement.
//
// The source of the evidence is the verifier and the policy it verified,
// so a later summary of the same verification replaces an earlier one for
// the controls it lists. Its date is that of the verification.
//
// The evidence records the attestation as the statement describes it.
// Nothing is verified here: the evidence says the signature was verified,
// and by which identities, when whoever read the attestation verified it.
func FromStatement(statement attestation.Statement, opts ...Option) ([]*compliance.Evidence, error) {
	if statement == nil || statement.GetPredicate() == nil {
		return nil, fmt.Errorf("%w: no predicate", ErrNotSummary)
	}

	var (
		read *summary
		err  error
	)
	switch statement.GetPredicateType() {
	case PredicateTypeVSA:
		read, err = readVSA(statement.GetPredicate())
	case PredicateTypeSVR:
		read, err = readSVR(statement.GetPredicate())
	default:
		return nil, fmt.Errorf("%w: predicate of type %q", ErrNotSummary, statement.GetPredicateType())
	}
	if err != nil {
		return nil, err
	}

	o := &options{}
	for _, opt := range opts {
		opt(o)
	}
	if o.attestation == nil {
		o.attestation = describe.Statement(statement)
	}

	// A statement with no subject says its labels of nothing known
	subjects := []*compliance.Subject{}
	for _, subject := range statement.GetSubjects() {
		if s := describe.Subject(subject); s != nil {
			subjects = append(subjects, s)
		}
	}
	if len(subjects) == 0 {
		subjects = append(subjects, nil)
	}

	evidence := []*compliance.Evidence{}
	for _, label := range read.labels() {
		for _, subject := range subjects {
			evidence = append(evidence, &compliance.Evidence{
				Control:     compliance.ControlRef{ID: label},
				Status:      compliance.StatusPass,
				Source:      read.source(),
				Subject:     subject,
				Date:        read.date,
				Attestation: o.attestation,
			})
		}
	}
	return evidence, nil
}

// summary is what the summaries have in common.
type summary struct {
	// verifier is the id of who verified, and policy the URI of what it
	// verified against.
	verifier, policy string
	date             time.Time
	listed           []string
}

// source names the verification a summary is of.
func (s *summary) source() string {
	return strings.TrimSpace(s.verifier + " " + s.policy)
}

// labels returns the labels a summary lists that can be controls, once
// each.
func (s *summary) labels() []string {
	labels := make([]string, 0, len(s.listed))
	for _, label := range s.listed {
		label = strings.TrimSpace(label)
		if label == "" || label == labelFailed || slices.Contains(labels, label) {
			continue
		}
		labels = append(labels, label)
	}
	return labels
}
