// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package compliance

import v0 "github.com/policylabs/compliance/api/v0"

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

// Assessment is one verdict on a control: a policy, or a group of them,
// bound to the control was evaluated on a subject and ended in a status.
// It is the form evaluation results are read into, whatever they were
// written as.
//
// The verdict itself is the assessment of a compliance report, as its
// predicate defines it: the status, the policy applied, the evidence it
// was applied to and the attestation that states it. What is added here is
// what a check needs to place the verdict in a framework, and what those
// who read a report are shown of it.
//
// An assessment names its control and its framework as the evaluation did.
// It is matched to the definition of a framework later.
type Assessment struct {
	// Assessment is the verdict, as a report carries it. Its fields are
	// those of the assessment: Status, Policy, Evidence, Source, Time,
	// Inconclusive, Messages and Guidance.
	//
	// The policy is named by the id it has in the results it comes from:
	// that of a policy, or of a group or a block of them. The source is
	// nil when the results were not read from an attestation, and the
	// time when they do not say when the evaluation ended.
	*v0.Assessment

	// Framework is the framework the evaluation says the control is of.
	Framework FrameworkRef

	// Control is the control, or the item of one, the evaluation was
	// bound to.
	Control ControlRef

	// Subject is what was evaluated. Nil when the results do not say.
	Subject *Subject

	// The rest says more of the evaluation, for those who read a report.
	// None of it changes what the assessment counts for, and results that
	// are only a summary carry none.

	// Description says what the policy checks, in the words of its
	// author.
	Description string

	// PolicyGroup identifies the group of policies the policy is part
	// of, when it is a block of one or a policy in one.
	PolicyGroup string

	// Parts are the evaluations the status was drawn from, when the
	// policy is made of others: the policies of a group or of a block.
	Parts []*Part
}

// Verified reports if the signature of the attestation that states the
// assessment was verified: it says who signed it.
func (e *Assessment) Verified() bool {
	return len(e.GetSource().GetSigners()) > 0
}

// Part is one of the evaluations something made of others was drawn from:
// a policy of a group.
type Part struct {
	// Policy identifies what was evaluated: the id of the policy.
	Policy string

	// Status is how its evaluation ended.
	Status string

	// Description says what it checks.
	Description string

	// Messages say what did not hold in it.
	Messages []string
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

// Label returns the name of the control as evaluation results write it
// out: the framework, the class and the id joined with dashes, and the
// item after a dot (OSPS-AC-03.01). Parts that are not set are left out,
// and a control with no id has no label.
func (e *Assessment) Label() string {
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
