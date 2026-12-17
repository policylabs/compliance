// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package compliance

import (
	"errors"
	"fmt"
	"slices"

	v0 "github.com/policylabs/compliance/api/v0"
)

// ErrUnknownControl is the error of naming a control or an item the
// framework does not have.
var ErrUnknownControl = errors.New("unknown control")

// ErrExclusionReasons is the error of leaving a control or an item out of a
// check twice, for different reasons.
var ErrExclusionReasons = errors.New("excluded twice with different reasons")

// The statuses a check adds to those of an evaluation, for what is asked
// of a subject and was not answered by one.
const (
	// StatusNotEvaluated is the status of an item or a control no
	// assessment says anything of.
	StatusNotEvaluated = "NOT_EVALUATED"

	// StatusNotApplicable is the status of an item or a control
	// that is not asked for: it is retired, or outside of the profile.
	StatusNotApplicable = "NOT_APPLICABLE"

	// StatusPartial is the status of a control with items that
	// passed and others no assessment says anything of.
	StatusPartial = "PARTIAL"

	// StatusIncomplete is the status of a check in which nothing failed
	// and not everything asked for was evaluated. It is not a pass: the
	// subject was not shown to meet the framework.
	StatusIncomplete = "INCOMPLETE"

	// StatusExcluded is the status of an item or a control the
	// caller of the check asked to leave out of it. It is not the status
	// of an evaluation that was skipped, which is StatusSkip.
	StatusExcluded = "EXCLUDED"
)

// Options say what a check is of. A check with no options is of the whole
// framework, with all the assessments.
type Options struct {
	// Profile is the profile of the framework to check, empty for the
	// whole framework. A profile that is a level includes the ones below
	// it.
	Profile string

	// Subject is what compliance is checked of. When set, only the
	// assessments of evaluations run on it count: one on another subject,
	// or that does not say its subject, is set aside. When nil, all the
	// assessments are taken to be of one subject.
	Subject *Subject

	// Aliases are the identifiers policies name the framework by (OSPS),
	// for an assessment that does not declare the definition of its
	// framework. See Matcher.
	Aliases []string

	// AllowNotEvaluated lets a check pass with items nothing says were
	// evaluated, where it would be INCOMPLETE. They are reported as not evaluated all
	// the same, and the report is marked as not complete.
	AllowNotEvaluated bool

	// Exclude lists controls and items to leave out of the check, by
	// their id in the framework, with the reason for each. They are
	// reported as excluded and count neither for nor against the subject,
	// whatever the assessments say of them. Excluding a control excludes
	// its items. Naming one the framework does not have is an error, and
	// so is naming one twice with different reasons.
	//
	// A reason is not required. The report has it, so whoever reads that
	// something was left out can read why.
	Exclude []*v0.Exclusion
}

// Report is the outcome of checking a framework against assessments.
type Report struct {
	// Framework is the framework checked.
	Framework *Framework

	// Profile is the profile checked, empty for the whole framework.
	Profile string

	// Subject is what was checked, as the options said.
	Subject *Subject

	// Status is PASS when every item asked for passed and
	// SOFTFAIL when some only did unenforced. It is FAIL when something
	// failed, whatever else was not evaluated.
	//
	// When nothing failed and something was not evaluated it is
	// INCOMPLETE, unless that is allowed: then the status is that of what
	// was. It is NOT_EVALUATED when nothing was, allowed or not.
	//
	// It is NOT_APPLICABLE when nothing is asked for, so nothing could
	// be checked: the framework has no items in the profile, or
	// all of them were excluded.
	Status string

	// Complete is set when everything asked for was evaluated. What was
	// excluded is not asked for: Parameters lists it. A check
	// that allows items that were not evaluated can pass without
	// being complete: the subject was not shown to meet the framework,
	// only not to fail what was evaluated of it.
	Complete bool

	// Parameters are the choices the check was done with, as a report
	// attests them: two reports of the same framework on the same subject
	// may differ only for these.
	Parameters *v0.Parameters

	// Controls are the controls of the framework, all of them and in
	// its order, with what the assessments say of each.
	Controls []*ControlReport

	// Unmatched are the assessments that are about no control of the
	// framework.
	Unmatched []*Assessment

	// OtherSubjects are the assessments set aside for not being about the
	// subject checked.
	OtherSubjects []*Assessment

	// Superseded are the assessments replaced by later ones from the
	// same policy about the same control or item.
	Superseded []*Assessment
}

// ControlReport is what a check found of a control.
type ControlReport struct {
	// Control is the control of the framework.
	Control *Control

	// Status of the control:
	//
	//   - FAIL when an item asked for failed, or an assessment of the	//     control as a whole did;
	//   - PASS when every item asked for passed, SOFTFAIL when
	//     some only did unenforced;
	//   - PARTIAL when some passed and nothing says the others were
	//     evaluated;
	//   - NOT_EVALUATED when nothing says any of it was evaluated;
	//   - NOT_APPLICABLE when it is retired or asks for nothing in the
	//     profile;
	//   - EXCLUDED when it, or every item it asks for, was left out
	//     of the check.
	//
	// A control with no items takes its status from the assessments
	// about it.
	Status string

	// Items are the items of the control, all of them and
	// in its order.
	Items []*ItemReport

	// Assessments are those about the control as a whole, not about
	// one of its items.
	Assessments []*Assessment
}

// ItemReport is what a check found of an item.
type ItemReport struct {
	// Item is the item of the framework.
	Item *Item

	// Status of the item: FAIL when any assessment of it failed,
	// otherwise SOFTFAIL when any soft failed, otherwise PASS when any
	// passed. NOT_EVALUATED when there is none, NOT_APPLICABLE when the
	// item is not asked for, and EXCLUDED when it was left out of
	// the check.
	Status string

	// Assessments are those about the item.
	Assessments []*Assessment

	// Inherited is set when the status comes from assessments about the
	// control as a whole, for lack of any about the item.
	Inherited bool
}

// Check crosses a framework with assessments: it tells, for every control and
// item of the framework, what the assessments say of it.
//
// The assessments are matched to the framework as a Matcher does. Of the
// assessments of a policy about the same control or item, the
// latest stands: a later evaluation of a policy replaces an earlier one.
// An assessment of an evaluation that was skipped says nothing.
//
// An assessment of a control as a whole counts for each of its items
// that has none of its own: whoever bound a policy to the control said it
// checks the control. A failure of the control as a whole fails it
// whatever its items say.
func Check(fw *Framework, assessments []*Assessment, opts *Options) (*Report, error) {
	if fw == nil {
		return nil, errors.New("no framework to check")
	}
	if opts == nil {
		opts = &Options{}
	}
	scope, err := fw.Scope(opts.Profile)
	if err != nil {
		return nil, err
	}

	matcher := NewMatcher(fw, opts.Aliases...)
	excluded, err := matcher.excludes(opts.Exclude)
	if err != nil {
		return nil, err
	}

	report := &Report{
		Framework: fw,
		Profile:   opts.Profile,
		Subject:   opts.Subject,
		Parameters: &v0.Parameters{
			AllowNotEvaluated: opts.AllowNotEvaluated,
			Excluded:          excluded.list,
			Aliases:           slices.Clone(opts.Aliases),
		},
	}

	// Sort the assessments into the places of the framework they are about
	onControls := map[*Control]*placed{}
	onItems := map[*Item]*placed{}
	for _, e := range assessments {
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
		if match.Item != nil {
			place = at(onItems, match.Item)
		} else {
			place = at(onControls, match.Control)
		}
		if superseded := place.add(e); superseded != nil {
			report.Superseded = append(report.Superseded, superseded)
		}
	}

	softFailed := false
	statuses := make([]string, 0, len(fw.Controls))
	for _, control := range fw.Controls {
		cr := &ControlReport{Control: control}
		if place, ok := onControls[control]; ok {
			cr.Assessments = place.assessments
		}
		whole := rollup(cr.Assessments)

		leftOut := 0
		applicable := make([]string, 0, len(control.Items))
		for _, item := range control.Items {
			rr := &ItemReport{Item: item, Status: StatusNotApplicable}
			if place, ok := onItems[item]; ok {
				rr.Assessments = place.assessments
			}
			cr.Items = append(cr.Items, rr)
			if !scope.Applies(control, item) {
				continue
			}
			if excluded.controls[control] || excluded.items[item] {
				rr.Status = StatusExcluded
				leftOut++
				continue
			}
			rr.Status = rollup(rr.Assessments)
			if rr.Status == StatusNotEvaluated && whole != StatusNotEvaluated {
				rr.Status = whole
				rr.Inherited = true
			}
			applicable = append(applicable, rr.Status)
		}

		cr.Status = controlStatus(control, whole, applicable)
		switch {
		case control.Retired:
		case excluded.controls[control], len(applicable) == 0 && leftOut > 0:
			// Left out whole, or in everything it asks for
			cr.Status = StatusExcluded
		}
		if cr.Status != StatusNotApplicable && cr.Status != StatusExcluded {
			statuses = append(statuses, cr.Status)
			// A partial control can have items that soft
			// failed, which its status does not say
			if whole == StatusSoftFail || slices.Contains(applicable, StatusSoftFail) {
				softFailed = true
			}
		}
		report.Controls = append(report.Controls, cr)
	}

	report.Status, report.Complete = frameworkStatus(statuses, softFailed, opts.AllowNotEvaluated)
	return report, nil
}

// frameworkStatus returns the status of a check from those of the controls
// it asks for, and if all of what they ask for was evaluated. softFailed
// says if any of what was evaluated soft failed.
func frameworkStatus(controls []string, softFailed, allowNotEvaluated bool) (status string, complete bool) {
	if len(controls) == 0 {
		return StatusNotApplicable, false
	}
	has := func(status string) bool {
		return slices.Contains(controls, status)
	}
	complete = !has(StatusPartial) && !has(StatusNotEvaluated)

	switch {
	case has(StatusFail):
		return StatusFail, complete
	case !has(StatusPass) && !has(StatusSoftFail) && !has(StatusPartial):
		// Allowed or not, nothing at all was evaluated
		return StatusNotEvaluated, complete
	case !complete && !allowNotEvaluated:
		return StatusIncomplete, complete
	case softFailed:
		return StatusSoftFail, complete
	default:
		return StatusPass, complete
	}
}

// exclusions are the controls and items left out of a check.
type exclusions struct {
	controls map[*Control]bool
	items    map[*Item]bool

	// list has each of them once, in the order they were given, by the id
	// the framework writes.
	list []*v0.Exclusion
}

// excludes resolves what to leave out of a check in the framework. Ids are
// compared as the matcher compares them.
func (m *Matcher) excludes(exclude []*v0.Exclusion) (*exclusions, error) {
	ret := &exclusions{controls: map[*Control]bool{}, items: map[*Item]bool{}}
	reasons := map[string]string{}
	for _, e := range exclude {
		key := normalize(e.GetId())
		var id string
		if c, ok := m.controls[key]; ok {
			ret.controls[c] = true
			id = c.ID
		} else if r, ok := m.items[key]; ok {
			ret.items[r.item] = true
			id = r.item.ID
		} else {
			return nil, fmt.Errorf("%w: %q, asked to be excluded, is not in the framework", ErrUnknownControl, e.GetId())
		}
		reason, again := reasons[key]
		if again {
			if reason != e.GetReason() {
				return nil, fmt.Errorf("%w: %s", ErrExclusionReasons, id)
			}
			continue
		}
		reasons[key] = e.GetReason()
		ret.list = append(ret.list, &v0.Exclusion{Id: id, Reason: e.GetReason()})
	}
	return ret, nil
}

// controlStatus returns the status of a control from that of the assessments
// about it as a whole and those of its items that are asked for.
func controlStatus(control *Control, whole string, applicable []string) string {
	switch {
	case control.Retired:
		return StatusNotApplicable
	case len(control.Items) == 0:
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

// rollup returns the status a list of assessments comes to: FAIL when any
// failed, otherwise SOFTFAIL when any soft failed, otherwise PASS when any
// passed. An assessment of anything else, a skipped evaluation for one, says
// nothing: with none that does the status is NOT_EVALUATED.
func rollup(assessments []*Assessment) string {
	status := StatusNotEvaluated
	for _, e := range assessments {
		switch e.GetStatus() {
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

// placed are the assessments about one control or item.
type placed struct {
	assessments []*Assessment
}

func at[K comparable](places map[K]*placed, key K) *placed {
	place, ok := places[key]
	if !ok {
		place = &placed{}
		places[key] = place
	}
	return place
}

// add adds an assessment to a place. When the place has one of the same
// policy the later of the two stands, taking its position, and the other
// is returned. An assessment that does not name its policy replaces none.
func (p *placed) add(e *Assessment) (superseded *Assessment) {
	if policy := e.GetPolicy().GetName(); policy != "" {
		for i, old := range p.assessments {
			if old.GetPolicy().GetName() != policy {
				continue
			}
			if e.GetTime().AsTime().Before(old.GetTime().AsTime()) {
				return e
			}
			p.assessments[i] = e
			return old
		}
	}
	p.assessments = append(p.assessments, e)
	return nil
}

// sameSubject reports if an assessment on a subject is about the one checked:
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
