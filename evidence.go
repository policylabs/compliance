// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package compliance

import "time"

// The statuses an evaluation can end in.
const (
	// StatusPass is the status of an evaluation that passed.
	StatusPass = "PASS"

	// StatusFail is the status of an evaluation that failed.
	StatusFail = "FAIL"

	// StatusSoftFail is the status of an evaluation that failed while
	// not enforced.
	StatusSoftFail = "SOFTFAIL"

	// StatusSkip is the status of an evaluation that did not apply to
	// its subject. Nothing was verified.
	StatusSkip = "SKIP"
)

// Evidence is what one evaluation says of one control: a policy, or a
// group of them, bound to the control was evaluated on a subject and ended
// in a status. It is the form evaluation results are read into, whatever
// they were written as.
//
// Evidence names its control and its framework as the evaluation did. It
// is matched to the definition of a framework later.
type Evidence struct {
	// Framework is the framework the evaluation says the control is of.
	Framework FrameworkRef

	// Control is the control, or the item of one, the evaluation was
	// bound to.
	Control ControlRef

	// Status is how the evaluation ended.
	Status string

	// Source identifies what was evaluated in the results it comes from:
	// the id of a policy, or of a group or a block of them.
	Source string

	// Subject is what was evaluated. Nil when the results do not say.
	Subject *Subject

	// Date is when the evaluation ended. Zero when the results do not
	// say.
	Date time.Time

	// Attestation is the attestation the results were read from. Nil
	// when they were not read from one.
	Attestation *Attestation

	// The rest says more of the evaluation, for those who read a report.
	// None of it changes what the evidence counts for, and results that
	// are only a summary carry none.

	// Description says what the source checks, in the words of its
	// author.
	Description string

	// Group identifies the group of policies the source is part of, when
	// it is a block of one or a policy in one.
	Group string

	// Errors are the messages of what did not hold in the evaluation.
	Errors []string

	// Parts are the evaluations the status was drawn from, when the
	// source is made of others: the policies of a group or of a block.
	Parts []*Part
}

// Part is one of the evaluations something made of others was drawn from:
// a policy of a group.
type Part struct {
	// Source identifies what was evaluated: the id of the policy.
	Source string

	// Status is how its evaluation ended.
	Status string

	// Description says what it checks.
	Description string

	// Errors are the messages of what did not hold in it.
	Errors []string
}

// FrameworkRef is how evaluation results name a framework.
type FrameworkRef struct {
	// ID is the identifier the author of the policies gave the
	// framework (OSPS). Two authors may use different ones for the same
	// framework.
	ID string

	// Name is the name the results give the framework.
	Name string

	// URI is the location of the definition of the framework, when the
	// results declare it. It is what tells for certain which framework
	// this is.
	URI string
}

// ControlRef is how evaluation results name a control of a framework.
type ControlRef struct {
	// Class is the class or family of the control in its framework
	// (AC).
	Class string

	// ID identifies the control (03).
	ID string

	// Item identifies a part of the control (01). Empty when the
	// evaluation was bound to the control as a whole.
	Item string

	// Title is the title the results give the control or the item.
	Title string
}

// Subject is what an evaluation was run on.
type Subject struct {
	// Name is the name of the subject.
	Name string

	// URI is the location of the subject.
	URI string

	// Digest is the digest of the subject, by algorithm.
	Digest map[string]string
}

// Attestation is the attestation evaluation results were read from.
type Attestation struct {
	// PredicateType is the type of the predicate of the attestation.
	PredicateType string

	// URI is where the attestation was read from.
	URI string

	// Digest is the digest of the attestation, by algorithm.
	Digest map[string]string

	// Verified is set when the signature of the attestation was
	// verified.
	Verified bool

	// Signers are the identities that signed the attestation, as
	// verified.
	Signers []string
}

// Label returns the name of the control as evaluation results write it
// out: the framework, the class and the id joined with dashes, and the
// item after a dot (OSPS-AC-03.01). Parts that are not set are left out,
// and a control with no id has no label.
func (e *Evidence) Label() string {
	if e.Control.ID == "" {
		return ""
	}
	label := e.Control.ID
	if e.Control.Class != "" {
		label = e.Control.Class + "-" + label
	}
	if e.Framework.ID != "" {
		label = e.Framework.ID + "-" + label
	}
	if e.Control.Item != "" {
		label += "." + e.Control.Item
	}
	return label
}
