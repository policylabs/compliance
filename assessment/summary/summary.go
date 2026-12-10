// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

// Package summary reads compliance assessments from the attestations that
// summarize a verification: SLSA verification summaries (VSA) and in-toto
// simple verification results (SVR).
//
// A summary lists labels of what its verifier found true of the subject:
// the verified levels of a VSA, the properties of an SVR. AMPEL writes in
// them the controls that passed (OSPS_AC_03, SLSA_BUILD_LEVEL_3). Each
// label is an assessment that a control passed, and that is all a summary can
// say:
//
//   - it never tells a failure. A control that is not listed may have
//     failed or not been evaluated at all, so a later summary that stops
//     listing a control does not replace an earlier one that did;
//   - a label names a control as a whole, never one of its items;
//   - it does not say which framework the control is of. The assessment is
//     matched to a framework by the label alone, which has to be the id of
//     the control in full.
//
// The labels of a summary are assessments whatever its overall result: a
// verification that failed still verified the levels it lists.
//
// The policy of the assessments is what the verification was done against,
// and their evidence the inputs the summary lists: a VSA says where they
// are and their digests, an SVR lists none.
package summary

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/policylabs/compliance"
	v0 "github.com/policylabs/compliance/api/v0"
	"github.com/policylabs/compliance/assessment/internal/describe"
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

// Option is an option of the readers of assessments.
type Option func(*options)

type options struct {
	attestation *v0.Attestation
}

// WithAttestation records the attestation the assessments were read from, in
// place of what the statement says of itself.
func WithAttestation(att *v0.Attestation) Option {
	return func(o *options) {
		o.attestation = att
	}
}

// IsSummary reports if a statement is a summary this package reads, by its
// predicate type.
func IsSummary(statement attestation.Statement) bool {
	return statement != nil && slices.Contains(PredicateTypes, statement.GetPredicateType())
}

// FromEnvelope returns the assessments in the summary an envelope carries.
// See FromStatement. What is known of the signature is that of the
// envelope when the statement in it says nothing.
func FromEnvelope(envelope attestation.Envelope, opts ...Option) ([]*compliance.Assessment, error) {
	if envelope == nil || envelope.GetStatement() == nil {
		return nil, fmt.Errorf("%w: no statement", ErrNotSummary)
	}
	// Before the options given, which have the last word
	opts = append([]Option{WithAttestation(describe.Envelope(envelope))}, opts...)
	return FromStatement(envelope.GetStatement(), opts...)
}

// FromStatement returns the assessments in a summary: one that a control
// passed for each label it lists and each subject of the statement.
//
// The policy of the assessment is named by the verifier and what it verified,
// so a later summary of the same verification replaces an earlier one for
// the controls it lists. Its date is that of the verification.
//
// The assessments record the attestation as the statement describes it.
// Nothing is verified here: the assessments say the signature was verified,
// and by which identities, when whoever read the attestation verified it.
func FromStatement(statement attestation.Statement, opts ...Option) ([]*compliance.Assessment, error) {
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

	assessments := []*compliance.Assessment{}
	for _, label := range read.labels() {
		for _, subject := range subjects {
			assessments = append(assessments, &compliance.Assessment{
				Assessment: &v0.Assessment{
					Status:   compliance.StatusPass,
					Policy:   read.descriptor(),
					Evidence: read.inputs,
					Source:   o.attestation,
					Time:     read.time(),
				},
				Control: compliance.ControlRef{ID: label},
				Subject: subject,
			})
		}
	}
	return assessments, nil
}

// summary is what the summaries have in common.
type summary struct {
	// verifier is the id of who verified, and policy the URI of what it
	// verified against.
	verifier, policy string
	// policyDigest is the digest of what it verified against, when the
	// summary says.
	policyDigest map[string]string
	// inputs are the attestations the verification read, when the
	// summary lists them.
	inputs []*v0.Attestation
	date   time.Time
	listed []string
}

// descriptor describes what the verification was done against: named as
// the verification is, with its location and digest when the summary says
// them.
func (s *summary) descriptor() *intoto.ResourceDescriptor {
	return &intoto.ResourceDescriptor{
		Name:   s.source(),
		Uri:    s.policy,
		Digest: maps.Clone(s.policyDigest),
	}
}

// time returns when the verification was done, nil when the summary does
// not say.
func (s *summary) time() *timestamppb.Timestamp {
	if s.date.IsZero() {
		return nil
	}
	return timestamppb.New(s.date)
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
