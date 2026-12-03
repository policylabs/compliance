// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package compliance

import (
	"errors"
	"slices"
)

// The statuses a check adds to those of an evaluation, for what is asked
// of a subject and was not answered by one.
const (
	// StatusNotEvaluated is the status of a requirement or a control no
	// evidence says anything of.
	StatusNotEvaluated = "NOT_EVALUATED"

	// StatusNotApplicable is the status of a requirement or a control
	// that is not asked for: it is retired, or outside of the profile.
	StatusNotApplicable = "NOT_APPLICABLE"

	// StatusPartial is the status of a control with requirements that
	// passed and others no evidence says anything of.
	StatusPartial = "PARTIAL"
)

// Options say what a check is of.
type Options struct {
	// Profile is the profile of the framework to check, empty for the
	// whole framework. A profile that is a level includes the ones below
	// it.
	Profile string

	// Subject is what compliance is checked of. When set, only the
	// evidence of evaluations run on it counts: evidence on another
	// subject, or that does not say its subject, is set aside. When nil,
	// all the evidence is taken to be of one subject.
	Subject *Subject

	// Aliases are the identifiers policies name the framework by (OSPS),
	// for evidence that does not declare the definition of its
	// framework. See Matcher.
	Aliases []string
}

// Report is the outcome of checking a framework against evidence.
type Report struct {
	// Framework is the framework checked.
	Framework *Framework

	// Profile is the profile checked, empty for the whole framework.
	Profile string

	// Subject is what was checked, as the options said.
	Subject *Subject

	// Status is PASS when every requirement asked for passed and
	// SOFTFAIL when some only did unenforced. Otherwise it is FAIL: a
	// requirement failed, or nothing says it was evaluated.
	//
	// It is NOT_APPLICABLE when the framework asks for nothing in the
	// profile, so nothing could be checked.
	Status string

	// Controls are the controls of the framework, all of them and in
	// its order, with what the evidence says of each.
	Controls []*ControlReport

	// Unmatched is the evidence that is about no control of the
	// framework.
	Unmatched []*Evidence

	// OtherSubjects is the evidence set aside for not being about the
	// subject checked.
	OtherSubjects []*Evidence

	// Superseded is the evidence replaced by later evidence from the
	// same source about the same control or requirement.
	Superseded []*Evidence
}

// ControlReport is what a check found of a control.
type ControlReport struct {
	// Control is the control of the framework.
	Control *Control

	// Status of the control:
	//
	//   - FAIL when a requirement asked for failed, or evidence about the
	//     control as a whole did;
	//   - PASS when every requirement asked for passed, SOFTFAIL when
	//     some only did unenforced;
	//   - PARTIAL when some passed and nothing says the others were
	//     evaluated;
	//   - NOT_EVALUATED when nothing says any of it was evaluated;
	//   - NOT_APPLICABLE when it is retired or asks for nothing in the
	//     profile.
	//
	// A control with no requirements takes its status from the evidence
	// about it.
	Status string

	// Requirements are the requirements of the control, all of them and
	// in its order.
	Requirements []*RequirementReport

	// Evidence is the evidence about the control as a whole, not about
	// one of its requirements.
	Evidence []*Evidence
}

// RequirementReport is what a check found of a requirement.
type RequirementReport struct {
	// Requirement is the requirement of the framework.
	Requirement *Requirement

	// Status of the requirement: FAIL when any evidence of it failed,
	// otherwise SOFTFAIL when any soft failed, otherwise PASS when any
	// passed. NOT_EVALUATED when there is none, and NOT_APPLICABLE when
	// the requirement is not asked for.
	Status string

	// Evidence is the evidence about the requirement.
	Evidence []*Evidence

	// Inherited is set when the status comes from evidence about the
	// control as a whole, for lack of any about the requirement.
	Inherited bool
}

// Check crosses a framework with evidence: it tells, for every control and
// requirement of the framework, what the evidence says of it.
//
// The evidence is matched to the framework as a Matcher does. Of the
// evidence a source gives about the same control or requirement, the
// latest stands: a later evaluation of a policy replaces an earlier one.
// Evidence of an evaluation that was skipped says nothing.
//
// Evidence about a control as a whole counts for each of its requirements
// that has none of its own: whoever bound a policy to the control said it
// checks the control. A failure of the control as a whole fails it
// whatever its requirements say.
func Check(fw *Framework, evidence []*Evidence, opts Options) (*Report, error) {
	if fw == nil {
		return nil, errors.New("no framework to check")
	}
	scope, err := fw.Scope(opts.Profile)
	if err != nil {
		return nil, err
	}

	report := &Report{
		Framework: fw,
		Profile:   opts.Profile,
		Subject:   opts.Subject,
	}

	// Sort the evidence into the places of the framework it is about
	matcher := NewMatcher(fw, opts.Aliases...)
	onControls := map[*Control]*placed{}
	onRequirements := map[*Requirement]*placed{}
	for _, e := range evidence {
		if e == nil {
			continue
		}
		if opts.Subject != nil && !sameSubject(opts.Subject, e.Subject) {
			report.OtherSubjects = append(report.OtherSubjects, e)
			continue
		}
		match := matcher.Match(e)
		if match == nil {
			report.Unmatched = append(report.Unmatched, e)
			continue
		}
		var place *placed
		if match.Requirement != nil {
			place = at(onRequirements, match.Requirement)
		} else {
			place = at(onControls, match.Control)
		}
		if superseded := place.add(e); superseded != nil {
			report.Superseded = append(report.Superseded, superseded)
		}
	}

	asked := false
	statuses := make([]string, 0, len(fw.Controls))
	for _, control := range fw.Controls {
		cr := &ControlReport{Control: control}
		if place, ok := onControls[control]; ok {
			cr.Evidence = place.evidence
		}
		whole := rollup(cr.Evidence)

		applicable := make([]string, 0, len(control.Requirements))
		for _, requirement := range control.Requirements {
			rr := &RequirementReport{Requirement: requirement, Status: StatusNotApplicable}
			if place, ok := onRequirements[requirement]; ok {
				rr.Evidence = place.evidence
			}
			cr.Requirements = append(cr.Requirements, rr)
			if !scope.Applies(control, requirement) {
				continue
			}
			rr.Status = rollup(rr.Evidence)
			if rr.Status == StatusNotEvaluated && whole != StatusNotEvaluated {
				rr.Status = whole
				rr.Inherited = true
			}
			applicable = append(applicable, rr.Status)
		}

		cr.Status = controlStatus(control, whole, applicable)
		if cr.Status != StatusNotApplicable {
			asked = true
			statuses = append(statuses, cr.Status)
		}
		report.Controls = append(report.Controls, cr)
	}

	switch {
	case !asked:
		report.Status = StatusNotApplicable
	case slices.ContainsFunc(statuses, func(s string) bool {
		return s == StatusFail || s == StatusPartial || s == StatusNotEvaluated
	}):
		report.Status = StatusFail
	case slices.Contains(statuses, StatusSoftFail):
		report.Status = StatusSoftFail
	default:
		report.Status = StatusPass
	}
	return report, nil
}

// controlStatus returns the status of a control from that of the evidence
// about it as a whole and those of its requirements that are asked for.
func controlStatus(control *Control, whole string, applicable []string) string {
	switch {
	case control.Retired:
		return StatusNotApplicable
	case len(control.Requirements) == 0:
		// Nothing breaks the control down: it is what is evaluated
		return whole
	case len(applicable) == 0:
		return StatusNotApplicable
	case whole == StatusFail || slices.Contains(applicable, StatusFail):
		return StatusFail
	}

	evaluated := 0
	for _, status := range applicable {
		if status != StatusNotEvaluated {
			evaluated++
		}
	}
	switch {
	case evaluated == 0:
		return StatusNotEvaluated
	case evaluated < len(applicable):
		return StatusPartial
	case whole == StatusSoftFail || slices.Contains(applicable, StatusSoftFail):
		return StatusSoftFail
	default:
		return StatusPass
	}
}

// rollup returns the status a list of evidence comes to: FAIL when any
// failed, otherwise SOFTFAIL when any soft failed, otherwise PASS when any
// passed. Evidence of anything else, a skipped evaluation for one, says
// nothing: with none that does the status is NOT_EVALUATED.
func rollup(evidence []*Evidence) string {
	status := StatusNotEvaluated
	for _, e := range evidence {
		switch e.Status {
		case StatusFail:
			return StatusFail
		case StatusSoftFail:
			status = StatusSoftFail
		case StatusPass:
			if status == StatusNotEvaluated {
				status = StatusPass
			}
		}
	}
	return status
}

// placed is the evidence about one control or requirement.
type placed struct {
	evidence []*Evidence
}

func at[K comparable](places map[K]*placed, key K) *placed {
	place, ok := places[key]
	if !ok {
		place = &placed{}
		places[key] = place
	}
	return place
}

// add adds evidence to a place. When the place has evidence from the same
// source the later of the two stands, taking its position, and the other
// is returned. Evidence that does not say its source replaces none.
func (p *placed) add(e *Evidence) (superseded *Evidence) {
	if e.Source != "" {
		for i, old := range p.evidence {
			if old.Source != e.Source {
				continue
			}
			if e.Date.Before(old.Date) {
				return e
			}
			p.evidence[i] = e
			return old
		}
	}
	p.evidence = append(p.evidence, e)
	return nil
}

// sameSubject reports if evidence on a subject is about the one checked:
// they share a digest algorithm, and every one they share has the same
// value.
func sameSubject(checked, of *Subject) bool {
	if checked == nil || of == nil {
		return false
	}
	shared := 0
	for algorithm, value := range checked.Digest {
		other, ok := of.Digest[algorithm]
		if !ok {
			continue
		}
		if other != value {
			return false
		}
		shared++
	}
	return shared > 0
}
