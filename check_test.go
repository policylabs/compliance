// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package compliance

import (
	"testing"
	"time"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	v0 "github.com/policylabs/compliance/api/v0"
)

// checkFramework has two levels and a control for each case:
//
//	FW-A-01  .01 (level 1), .02 (level 2)
//	FW-A-02  .01 (everywhere)
//	FW-A-03  no requirements
//	FW-A-04  retired
func checkFramework() *Framework {
	return &Framework{
		ID:       "fw",
		Profiles: []*Profile{{ID: "l1"}, {ID: "l2"}},
		Levels:   [][]string{{"l1", "l2"}},
		Controls: []*Control{
			{ID: "FW-A-01", Requirements: []*Requirement{
				{ID: "FW-A-01.01", Profiles: []string{"l1"}},
				{ID: "FW-A-01.02", Profiles: []string{"l2"}},
			}},
			{ID: "FW-A-02", Requirements: []*Requirement{{ID: "FW-A-02.01"}}},
			{ID: "FW-A-03"},
			{ID: "FW-A-04", Retired: true, Requirements: []*Requirement{{ID: "FW-A-04.01"}}},
		},
	}
}

// verdict returns the verdict of a policy.
func verdict(policy, status string) *v0.Assessment {
	return &v0.Assessment{Status: status, Policy: &intoto.ResourceDescriptor{Name: policy}}
}

// ev returns an assessment of a policy about a control of FW, written as
// "01" or "01.02".
func ev(source, control, status string) *Assessment {
	e := &Assessment{
		Assessment: verdict(source, status),
		Framework:  FrameworkRef{ID: "FW"},
		Control:    ControlRef{Class: "A", ID: control},
	}
	if len(control) > 2 {
		e.Control.ID, e.Control.Item = control[:2], control[3:]
	}
	return e
}

// statuses flattens a report to the status of each control and
// requirement, an inherited one marked with a star.
func statuses(report *Report) map[string]string {
	ret := map[string]string{}
	for _, c := range report.Controls {
		ret[c.Control.ID] = c.Status
		for _, r := range c.Requirements {
			ret[r.Requirement.ID] = r.Status
			if r.Inherited {
				ret[r.Requirement.ID] += "*"
			}
		}
	}
	return ret
}

func TestCheck(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		profile     string
		assessments []*Assessment
		status      string
		expect      map[string]string
	}{
		{
			"everything-passed", "",
			[]*Assessment{
				ev("p1", "01.01", StatusPass), ev("p2", "01.02", StatusPass),
				ev("p3", "02.01", StatusPass), ev("p4", "03", StatusPass),
			},
			StatusPass,
			map[string]string{
				"FW-A-01": StatusPass, "FW-A-01.01": StatusPass, "FW-A-01.02": StatusPass,
				"FW-A-02": StatusPass, "FW-A-02.01": StatusPass,
				"FW-A-03": StatusPass,
				"FW-A-04": StatusNotApplicable, "FW-A-04.01": StatusNotApplicable,
			},
		},
		{
			"no-assessments", "", nil, StatusFail,
			map[string]string{
				"FW-A-01": StatusNotEvaluated, "FW-A-01.01": StatusNotEvaluated, "FW-A-01.02": StatusNotEvaluated,
				"FW-A-02": StatusNotEvaluated, "FW-A-02.01": StatusNotEvaluated,
				"FW-A-03": StatusNotEvaluated,
				"FW-A-04": StatusNotApplicable, "FW-A-04.01": StatusNotApplicable,
			},
		},
		{
			// Nothing failed, but not everything was evaluated
			"missing-assessments-fails", "",
			[]*Assessment{ev("p1", "01.01", StatusPass), ev("p3", "02.01", StatusPass), ev("p4", "03", StatusPass)},
			StatusFail,
			map[string]string{
				"FW-A-01": StatusPartial, "FW-A-01.01": StatusPass, "FW-A-01.02": StatusNotEvaluated,
				"FW-A-02": StatusPass, "FW-A-02.01": StatusPass,
				"FW-A-03": StatusPass,
				"FW-A-04": StatusNotApplicable, "FW-A-04.01": StatusNotApplicable,
			},
		},
		{
			// The same assessment is all the first level asks for
			"profile", "l1",
			[]*Assessment{ev("p1", "01.01", StatusPass), ev("p3", "02.01", StatusPass), ev("p4", "03", StatusPass)},
			StatusPass,
			map[string]string{
				"FW-A-01": StatusPass, "FW-A-01.01": StatusPass, "FW-A-01.02": StatusNotApplicable,
				"FW-A-02": StatusPass, "FW-A-02.01": StatusPass,
				"FW-A-03": StatusPass,
				"FW-A-04": StatusNotApplicable, "FW-A-04.01": StatusNotApplicable,
			},
		},
		{
			// A failure outside of the profile does not count
			"failure-not-asked-for", "l1",
			[]*Assessment{
				ev("p1", "01.01", StatusPass), ev("p2", "01.02", StatusFail),
				ev("p3", "02.01", StatusPass), ev("p4", "03", StatusPass),
				ev("p5", "04.01", StatusFail),
			},
			StatusPass,
			map[string]string{
				"FW-A-01": StatusPass, "FW-A-01.01": StatusPass, "FW-A-01.02": StatusNotApplicable,
				"FW-A-02": StatusPass, "FW-A-02.01": StatusPass,
				"FW-A-03": StatusPass,
				"FW-A-04": StatusNotApplicable, "FW-A-04.01": StatusNotApplicable,
			},
		},
		{
			// The level above includes the one below
			"level-includes-the-ones-below", "l2",
			[]*Assessment{
				ev("p1", "01.01", StatusFail), ev("p2", "01.02", StatusPass),
				ev("p3", "02.01", StatusPass), ev("p4", "03", StatusPass),
			},
			StatusFail,
			map[string]string{
				"FW-A-01": StatusFail, "FW-A-01.01": StatusFail, "FW-A-01.02": StatusPass,
				"FW-A-02": StatusPass, "FW-A-02.01": StatusPass,
				"FW-A-03": StatusPass,
				"FW-A-04": StatusNotApplicable, "FW-A-04.01": StatusNotApplicable,
			},
		},
		{
			"any-fail-fails-softfail-beats-pass", "",
			[]*Assessment{
				ev("p1", "01.01", StatusPass), ev("p1b", "01.01", StatusFail), ev("p1c", "01.01", StatusSoftFail),
				ev("p2", "01.02", StatusPass), ev("p2b", "01.02", StatusSoftFail),
				ev("p3", "02.01", StatusPass), ev("p4", "03", StatusPass),
			},
			StatusFail,
			map[string]string{
				"FW-A-01": StatusFail, "FW-A-01.01": StatusFail, "FW-A-01.02": StatusSoftFail,
				"FW-A-02": StatusPass, "FW-A-02.01": StatusPass,
				"FW-A-03": StatusPass,
				"FW-A-04": StatusNotApplicable, "FW-A-04.01": StatusNotApplicable,
			},
		},
		{
			"softfail", "",
			[]*Assessment{
				ev("p1", "01.01", StatusPass), ev("p2", "01.02", StatusSoftFail),
				ev("p3", "02.01", StatusPass), ev("p4", "03", StatusSoftFail),
			},
			StatusSoftFail,
			map[string]string{
				"FW-A-01": StatusSoftFail, "FW-A-01.01": StatusPass, "FW-A-01.02": StatusSoftFail,
				"FW-A-02": StatusPass, "FW-A-02.01": StatusPass,
				"FW-A-03": StatusSoftFail,
				"FW-A-04": StatusNotApplicable, "FW-A-04.01": StatusNotApplicable,
			},
		},
		{
			// An assessment of a control counts for the requirements
			// with none of their own
			"control-as-a-whole", "",
			[]*Assessment{
				ev("p1", "01", StatusPass), ev("p2", "01.02", StatusSoftFail),
				ev("p3", "02", StatusPass), ev("p4", "03", StatusPass),
			},
			StatusSoftFail,
			map[string]string{
				"FW-A-01": StatusSoftFail, "FW-A-01.01": StatusPass + "*", "FW-A-01.02": StatusSoftFail,
				"FW-A-02": StatusPass, "FW-A-02.01": StatusPass + "*",
				"FW-A-03": StatusPass,
				"FW-A-04": StatusNotApplicable, "FW-A-04.01": StatusNotApplicable,
			},
		},
		{
			// A failure of the control fails it whatever its
			// requirements say
			"control-as-a-whole-failed", "",
			[]*Assessment{
				ev("p0", "01", StatusFail), ev("p1", "01.01", StatusPass), ev("p2", "01.02", StatusPass),
				ev("p3", "02.01", StatusPass), ev("p4", "03", StatusPass),
			},
			StatusFail,
			map[string]string{
				"FW-A-01": StatusFail, "FW-A-01.01": StatusPass, "FW-A-01.02": StatusPass,
				"FW-A-02": StatusPass, "FW-A-02.01": StatusPass,
				"FW-A-03": StatusPass,
				"FW-A-04": StatusNotApplicable, "FW-A-04.01": StatusNotApplicable,
			},
		},
		{
			// A skipped evaluation says nothing
			"skipped-evaluations", "",
			[]*Assessment{
				ev("p1", "01.01", StatusSkip), ev("p1b", "01.01", StatusPass),
				ev("p2", "01.02", StatusSkip),
				ev("p3", "02", StatusSkip), ev("p4", "03", StatusSkip),
			},
			StatusFail,
			map[string]string{
				"FW-A-01": StatusPartial, "FW-A-01.01": StatusPass, "FW-A-01.02": StatusNotEvaluated,
				"FW-A-02": StatusNotEvaluated, "FW-A-02.01": StatusNotEvaluated,
				"FW-A-03": StatusNotEvaluated,
				"FW-A-04": StatusNotApplicable, "FW-A-04.01": StatusNotApplicable,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			report, err := Check(checkFramework(), tc.assessments, &Options{Profile: tc.profile})
			require.NoError(t, err)
			require.Equal(t, tc.status, report.Status)
			require.Equal(t, tc.expect, statuses(report))
			require.Equal(t, tc.profile, report.Profile)
			require.Len(t, report.Controls, 4, "every control is reported")
		})
	}
}

// Of what a policy says of the same thing, the latest stands.
func TestCheckLatestWins(t *testing.T) {
	t.Parallel()
	at := func(e *Assessment, day int) *Assessment {
		e.Time = timestamppb.New(time.Date(2026, 12, day, 0, 0, 0, 0, time.UTC))
		return e
	}
	old := at(ev("p", "02.01", StatusFail), 1)
	latest := at(ev("p", "02.01", StatusPass), 3)
	between := at(ev("p", "02.01", StatusSoftFail), 2)
	other := at(ev("q", "02.01", StatusPass), 1)
	elsewhere := at(ev("p", "03", StatusFail), 1)

	for name, order := range map[string][]*Assessment{
		"oldest-first": {old, between, latest, other, elsewhere},
		"latest-first": {latest, other, elsewhere, between, old},
	} {
		report, err := Check(checkFramework(), order, &Options{})
		require.NoError(t, err, name)
		got := statuses(report)
		require.Equal(t, StatusPass, got["FW-A-02.01"], name)
		require.Equal(t, StatusFail, got["FW-A-03"], "the same policy about another control stands on its own")
		require.ElementsMatch(t, []*Assessment{old, between}, report.Superseded, name)
		require.ElementsMatch(t, []*Assessment{latest, other}, report.Controls[1].Requirements[0].Assessments, name)
	}

	// An assessment that says no date is taken in the order given, and
	// one that says no source replaces nothing
	first, second := ev("p", "03", StatusFail), ev("p", "03", StatusPass)
	anon1, anon2 := ev("", "03", StatusPass), ev("", "03", StatusPass)
	report, err := Check(checkFramework(), []*Assessment{first, second, anon1, anon2}, &Options{})
	require.NoError(t, err)
	require.Equal(t, StatusPass, statuses(report)["FW-A-03"])
	require.Equal(t, []*Assessment{first}, report.Superseded)
	require.Len(t, report.Controls[2].Assessments, 3)
}

func TestCheckSubject(t *testing.T) {
	t.Parallel()
	on := func(e *Assessment, digest map[string]string) *Assessment {
		if digest != nil {
			e.Subject = &Subject{Digest: digest}
		}
		return e
	}
	mine := on(ev("p", "03", StatusPass), map[string]string{"sha256": "aaa", "sha1": "111"})
	another := on(ev("q", "03", StatusFail), map[string]string{"sha256": "bbb"})
	unrelated := on(ev("r", "03", StatusFail), map[string]string{"sha512": "aaa"})
	conflicting := on(ev("s", "03", StatusFail), map[string]string{"sha256": "aaa", "sha1": "999"})
	unsaid := on(ev("t", "03", StatusFail), nil)
	all := []*Assessment{mine, another, unrelated, conflicting, unsaid}

	subject := &Subject{Name: "app", Digest: map[string]string{"sha256": "aaa", "sha1": "111"}}
	report, err := Check(checkFramework(), all, &Options{Subject: subject})
	require.NoError(t, err)
	require.Same(t, subject, report.Subject)
	require.Equal(t, StatusPass, statuses(report)["FW-A-03"])
	require.Equal(t, []*Assessment{another, unrelated, conflicting, unsaid}, report.OtherSubjects)

	// With no subject asked, all the assessments are of the one checked
	report, err = Check(checkFramework(), all, &Options{})
	require.NoError(t, err)
	require.Equal(t, StatusFail, statuses(report)["FW-A-03"])
	require.Empty(t, report.OtherSubjects)
}

func TestCheckUnmatchedAndAliases(t *testing.T) {
	t.Parallel()
	unknown := ev("p", "99", StatusFail)
	foreign := &Assessment{
		Assessment: verdict("q", StatusFail), Framework: FrameworkRef{ID: "OTHER"}, Control: ControlRef{ID: "X"},
	}
	// Names the framework by an id of its author and the control by its
	// short form
	aliased := &Assessment{
		Assessment: verdict("r", StatusPass), Framework: FrameworkRef{ID: "mine"}, Control: ControlRef{ID: "FW-A-03"},
	}
	all := []*Assessment{unknown, nil, foreign, aliased}

	report, err := Check(checkFramework(), all, &Options{})
	require.NoError(t, err)
	require.Equal(t, []*Assessment{unknown, foreign, aliased}, report.Unmatched)
	require.Equal(t, StatusNotEvaluated, statuses(report)["FW-A-03"])

	report, err = Check(checkFramework(), all, &Options{Aliases: []string{"mine"}})
	require.NoError(t, err)
	require.Equal(t, []*Assessment{unknown, foreign}, report.Unmatched)
	require.Equal(t, StatusPass, statuses(report)["FW-A-03"])
}

func TestCheckNothingAsked(t *testing.T) {
	t.Parallel()
	// A profile nothing applies in, and a framework with no controls
	fw := &Framework{
		Profiles: []*Profile{{ID: "empty"}, {ID: "full"}},
		Controls: []*Control{{ID: "C", Requirements: []*Requirement{{ID: "C.1", Profiles: []string{"full"}}}}},
	}
	report, err := Check(fw, nil, &Options{Profile: "empty"})
	require.NoError(t, err)
	require.Equal(t, StatusNotApplicable, report.Status)
	require.Equal(t, StatusNotApplicable, report.Controls[0].Status)

	report, err = Check(&Framework{}, []*Assessment{ev("p", "03", StatusPass)}, &Options{})
	require.NoError(t, err)
	require.Equal(t, StatusNotApplicable, report.Status)
	require.Len(t, report.Unmatched, 1)
}

// Requirements nothing says were evaluated can be kept from failing the
// check. It is then not complete.
func TestCheckAllowNotEvaluated(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		assessments []*Assessment
		// The status failing on them, and allowing them
		strict, allowed string
		complete        bool
	}{
		{
			"everything-evaluated",
			[]*Assessment{ev("a", "01", StatusPass), ev("b", "02", StatusPass), ev("c", "03", StatusPass)},
			StatusPass, StatusPass, true,
		},
		{
			"some-not-evaluated",
			[]*Assessment{ev("a", "01.01", StatusPass)},
			StatusFail, StatusPass, false,
		},
		{
			"some-not-evaluated-softfail",
			[]*Assessment{ev("a", "01.01", StatusSoftFail), ev("c", "03", StatusPass)},
			StatusFail, StatusSoftFail, false,
		},
		{
			// A failure fails either way
			"a-failure",
			[]*Assessment{ev("a", "01.01", StatusFail)},
			StatusFail, StatusFail, false,
		},
		{
			"a-failure-everything-evaluated",
			[]*Assessment{ev("a", "01", StatusPass), ev("b", "02", StatusFail), ev("c", "03", StatusPass)},
			StatusFail, StatusFail, true,
		},
		{
			// Allowed, but then nothing was checked at all
			"nothing-evaluated", nil,
			StatusFail, StatusNotEvaluated, false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			report, err := Check(checkFramework(), tc.assessments, &Options{})
			require.NoError(t, err)
			require.Equal(t, tc.strict, report.Status)
			require.Equal(t, tc.complete, report.Complete)

			allowing, err := Check(checkFramework(), tc.assessments, &Options{AllowNotEvaluated: true})
			require.NoError(t, err)
			require.Equal(t, tc.allowed, allowing.Status)
			require.Equal(t, tc.complete, allowing.Complete)

			// What is reported of the controls is the same
			require.Equal(t, statuses(report), statuses(allowing))
		})
	}
}

// Controls and requirements can be left out of a check.
func TestCheckSkip(t *testing.T) {
	t.Parallel()
	assessments := []*Assessment{
		ev("a", "01.01", StatusPass), ev("b", "01.02", StatusFail),
		ev("c", "02", StatusFail),
	}

	// Without skipping: a failed requirement, a failed control and one
	// that was not evaluated
	report, err := Check(checkFramework(), assessments, &Options{})
	require.NoError(t, err)
	require.Equal(t, StatusFail, report.Status)

	for _, tc := range []struct {
		name     string
		skip     []string
		status   string
		complete bool
		expect   map[string]string
	}{
		{
			"a-requirement",
			[]string{"FW-A-01.02"},
			StatusFail, false,
			map[string]string{
				"FW-A-01": StatusPass, "FW-A-01.01": StatusPass, "FW-A-01.02": StatusSkipped,
				"FW-A-02": StatusFail, "FW-A-02.01": StatusFail + "*",
				"FW-A-03": StatusNotEvaluated,
			},
		},
		{
			// Ids are compared as an assessment is matched
			"what-fails-and-what-is-missing",
			[]string{"fw_a_01.02", "FW-A-02", "fw-a-03"},
			StatusPass, true,
			map[string]string{
				"FW-A-01": StatusPass, "FW-A-01.01": StatusPass, "FW-A-01.02": StatusSkipped,
				"FW-A-02": StatusSkipped, "FW-A-02.01": StatusSkipped,
				"FW-A-03": StatusSkipped,
			},
		},
		{
			// Every requirement of a control skipped skips it
			"every-requirement-of-a-control",
			[]string{"FW-A-01.01", "FW-A-01.02", "FW-A-02.01", "FW-A-03"},
			StatusNotApplicable, false,
			map[string]string{
				"FW-A-01": StatusSkipped, "FW-A-01.01": StatusSkipped, "FW-A-01.02": StatusSkipped,
				"FW-A-02": StatusSkipped, "FW-A-02.01": StatusSkipped,
				"FW-A-03": StatusSkipped,
			},
		},
		{
			// What is not asked for stays not applicable
			"retired-control",
			[]string{"FW-A-04", "FW-A-02", "FW-A-03", "FW-A-01.02"},
			StatusPass, true,
			map[string]string{
				"FW-A-01": StatusPass, "FW-A-01.01": StatusPass, "FW-A-01.02": StatusSkipped,
				"FW-A-02": StatusSkipped, "FW-A-02.01": StatusSkipped,
				"FW-A-03": StatusSkipped,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			report, err := Check(checkFramework(), assessments, &Options{Skip: tc.skip})
			require.NoError(t, err)
			require.Equal(t, tc.status, report.Status)
			require.Equal(t, tc.complete, report.Complete)

			tc.expect["FW-A-04"] = StatusNotApplicable
			tc.expect["FW-A-04.01"] = StatusNotApplicable
			require.Equal(t, tc.expect, statuses(report))
		})
	}

	// The assessments of what is skipped are still reported
	report, err = Check(checkFramework(), assessments, &Options{Skip: []string{"FW-A-02"}})
	require.NoError(t, err)
	require.Len(t, report.Controls[1].Assessments, 1)

	// Outside of the profile, a skipped requirement is not asked for
	report, err = Check(checkFramework(), assessments, &Options{Profile: "l1", Skip: []string{"FW-A-01.02"}})
	require.NoError(t, err)
	require.Equal(t, StatusNotApplicable, statuses(report)["FW-A-01.02"])

	_, err = Check(checkFramework(), assessments, &Options{Skip: []string{"FW-A-02", "FW-A-99"}})
	require.ErrorIs(t, err, ErrUnknownControl)
	require.ErrorContains(t, err, "FW-A-99")
}

func TestCheckErrors(t *testing.T) {
	t.Parallel()
	_, err := Check(nil, nil, &Options{})
	require.Error(t, err)

	// No options is a check of the whole framework
	report, err := Check(checkFramework(), nil, nil)
	require.NoError(t, err)
	require.Equal(t, StatusFail, report.Status)

	_, err = Check(checkFramework(), nil, &Options{Profile: "l9"})
	require.ErrorIs(t, err, ErrUnknownProfile)
}
