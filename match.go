// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package compliance

import "strings"

// MatchBy says what told that an assessment is about a framework.
type MatchBy string

const (
	// ByDefinition is the match of an assessment that declares the definition
	// of its framework, and it is the one the framework was read from.
	// It is the certain one.
	ByDefinition MatchBy = "definition"

	// ByAlias is the match of an assessment that names its framework by an
	// identifier the caller said is the framework's, or by the id the
	// definition gives itself.
	ByAlias MatchBy = "alias"

	// ByLabel is the match of an assessment whose control, written out in
	// full, is one of the framework: nothing else ties them.
	ByLabel MatchBy = "label"
)

// Match is the place in a framework an assessment is about.
type Match struct {
	// Control is the control the assessment is about.
	Control *Control

	// Requirement is the requirement of the control the assessment is
	// about. Nil when the assessment is about the control as a whole.
	Requirement *Requirement

	// By says what told the assessment is about the framework.
	By MatchBy
}

// Matcher tells which control or requirement of a framework an assessment is
// about.
//
// An assessment names its framework and its control as the authors of the
// policies wrote them, so they are matched in two steps.
//
// First, the framework. An assessment is about it when, in this order:
//
//   - it declares the definition of its framework, and it is the URI the
//     framework was read from, or the one of a document its definition
//     imports: a control of a catalog is the same one in the profiles
//     that select it. When it declares another, it is an assessment of another
//     framework and nothing else is tried;
//   - it names its framework by one of the aliases of the matcher, or by
//     the id the definition gives itself;
//   - its control written out in full (OSPS-AC-03) is one of the
//     framework.
//
// Then, the control. The forms a control can be written in are tried from
// the most to the least specific: the framework, the class and the id
// joined with dashes, then the class and the id, then the id alone. The
// shorter forms are only tried once the framework is told by its
// definition or by an alias: an id alone says too little to be what ties
// an assessment to a framework. An assessment of an item is about the
// requirement named by the control, a dot and the item (OSPS-AC-03.01).
//
// Ids are compared ignoring case, and taking an underscore for a dash.
type Matcher struct {
	framework *Framework
	aliases   map[string]bool

	// definitions are the URIs that identify the framework.
	definitions map[string]bool

	// controls and requirements are those of the framework by their
	// normalized id.
	controls     map[string]*Control
	requirements map[string]requirementOf
}

type requirementOf struct {
	requirement *Requirement
	control     *Control
}

// NewMatcher returns a matcher of assessments to a framework. The aliases are
// the identifiers policies name the framework by (OSPS), for assessments that
// does not declare its definition.
func NewMatcher(fw *Framework, aliases ...string) *Matcher {
	m := &Matcher{
		framework:    fw,
		definitions:  map[string]bool{},
		aliases:      map[string]bool{},
		controls:     map[string]*Control{},
		requirements: map[string]requirementOf{},
	}
	for _, uri := range fw.Definition.URIs() {
		m.definitions[uri] = true
	}
	for _, alias := range append(aliases, fw.ID) {
		if alias != "" {
			m.aliases[normalize(alias)] = true
		}
	}
	for _, c := range fw.Controls {
		if _, ok := m.controls[normalize(c.ID)]; !ok {
			m.controls[normalize(c.ID)] = c
		}
		for _, r := range c.Requirements {
			if _, ok := m.requirements[normalize(r.ID)]; !ok {
				m.requirements[normalize(r.ID)] = requirementOf{requirement: r, control: c}
			}
		}
	}
	return m
}

// Match returns the control or requirement of the framework the assessment
// is about, nil when it is about none.
func (m *Matcher) Match(e *Assessment) *Match {
	if e == nil || e.Control.ID == "" {
		return nil
	}

	by := ByLabel
	switch {
	case e.Framework.URI != "" && len(m.definitions) > 0:
		if !m.definitions[e.Framework.URI] {
			return nil
		}
		by = ByDefinition
	case e.Framework.ID != "" && m.aliases[normalize(e.Framework.ID)]:
		by = ByAlias
	}

	full := e.Control.ID
	if e.Control.Class != "" {
		full = e.Control.Class + "-" + full
	}
	candidates := []string{}
	if e.Framework.ID != "" {
		candidates = append(candidates, e.Framework.ID+"-"+full)
	} else {
		// With no framework named, this is all there is to write
		candidates = append(candidates, full)
	}
	if by != ByLabel {
		candidates = append(candidates, full, e.Control.ID)
	}

	for _, candidate := range candidates {
		if match := m.lookup(candidate, e.Control.Item); match != nil {
			match.By = by
			return match
		}
	}
	return nil
}

// lookup finds what a control written in one form, and an item of it, name
// in the framework.
func (m *Matcher) lookup(control, item string) *Match {
	if item != "" {
		if r, ok := m.requirements[normalize(control+"."+item)]; ok {
			return &Match{Control: r.control, Requirement: r.requirement}
		}
		return nil
	}
	if c, ok := m.controls[normalize(control)]; ok {
		return &Match{Control: c}
	}
	// An assessment may name a requirement whole, with no item
	if r, ok := m.requirements[normalize(control)]; ok {
		return &Match{Control: r.control, Requirement: r.requirement}
	}
	return nil
}

// normalize returns an id in the form ids are compared in.
func normalize(id string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(id)), "_", "-")
}
