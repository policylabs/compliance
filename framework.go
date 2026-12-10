// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package compliance

import (
	"errors"
	"fmt"
	"slices"
)

// ErrInvalidFramework is the error of a framework that does not hold
// together: see Framework.Validate.
var ErrInvalidFramework = errors.New("invalid framework")

// Framework is the definition of a compliance framework: the controls a
// subject is to meet and, for each one, the requirements that are verified
// to tell if it does.
type Framework struct {
	// ID is the identifier the definition gives itself (osps-baseline).
	// It is not what identifies the framework when matching evaluation
	// results to it: that is where the definition was read from, see
	// Definition.
	ID string

	// Title is the name of the framework.
	Title string

	// Version is the version string of the definition, as its author
	// wrote it.
	Version string

	// Description says what the framework is for.
	Description string

	// Definition is the document the framework was read from. Nil when
	// it was not read from one.
	Definition *Definition

	// Profiles are the subsets of the framework that can be asked for on
	// their own (maturity-1). A requirement lists the profiles it
	// applies in.
	Profiles []*Profile

	// Levels are the profiles that are levels: ordered sets in which
	// each profile contains the requirements of the ones before it. A
	// framework may have more than one set, each ordered on its own, and
	// a profile is in one set at most.
	Levels [][]string

	// Groups are the sections the controls are organized in.
	Groups []*Group

	// Controls are the controls of the framework, in the order of its
	// definition.
	Controls []*Control

	// References are the documents the definition refers to, which the
	// mappings and the links of its controls name.
	References []*Reference
}

// Definition is the document a framework was read from.
type Definition struct {
	// URI is the location of the document. It is what identifies the
	// framework: two definitions read from the same URI are the same
	// framework, whatever they call themselves.
	URI string

	// Digest is the digest of the document as it was read, by algorithm.
	Digest map[string]string

	// Format is the format the document was written in.
	Format string

	// Imports are the documents the definition was put together from,
	// when it is not all in one: the catalogs an OSCAL profile selects
	// its controls from, and the profiles between them. The controls of
	// the framework are theirs, so what is said of a framework defined by
	// one of them is said of this one too.
	Imports []*Definition
}

// URIs returns the locations that identify the framework of a definition:
// its own, and those of the documents it imports, at any depth.
func (d *Definition) URIs() []string {
	if d == nil {
		return nil
	}
	ret := []string{}
	if d.URI != "" {
		ret = append(ret, d.URI)
	}
	for _, imported := range d.Imports {
		for _, uri := range imported.URIs() {
			if !slices.Contains(ret, uri) {
				ret = append(ret, uri)
			}
		}
	}
	return ret
}

// Profile is a subset of a framework that is applicable on its own.
type Profile struct {
	// ID is what requirements and callers name the profile by.
	ID string

	// Title is the name of the profile.
	Title string

	// Description says what the profile is for.
	Description string
}

// Group is a section of a framework. It only organizes controls: nothing
// can be asked to meet a group.
type Group struct {
	// ID is what controls name the group by.
	ID string

	// Title is the name of the group.
	Title string

	// Description says what the controls of the group have in common.
	Description string
}

// Control is a safeguard with an objective, met when its requirements are.
type Control struct {
	// ID identifies the control in the framework (OSPS-AC-03).
	ID string

	// Title is the name of the control.
	Title string

	// Objective is the statement of what the control is to achieve.
	Objective string

	// Group is the id of the group the control belongs to.
	Group string

	// Retired is set when the control is no longer part of the
	// framework. Nothing is owed for a retired control.
	Retired bool

	// ReplacedBy is the id of the control that took the place of a
	// retired one, when the definition says.
	ReplacedBy string

	// The rest is what the definition says of the control for those who
	// read it. None of it changes what is owed for the control.

	// Guidance is the discussion of the control in the definition: what
	// it is about and how it is meant, beyond what its requirements ask.
	Guidance string

	// Links point to more about the control.
	Links []*Link

	// Mappings tell which entries of other documents the control is
	// related to: the references of the framework.
	Mappings []*Mapping

	// Requirements are the conditions verified to tell if the control
	// is met.
	Requirements []*Requirement
}

// Requirement is a condition of a control that an evaluation can verify.
// It is the unit compliance is told by.
type Requirement struct {
	// ID identifies the requirement in the framework (OSPS-AC-03.01).
	ID string

	// Text is the body of the requirement.
	Text string

	// Recommendation is the definition's advice on meeting it.
	Recommendation string

	// Profiles are the ids of the profiles the requirement applies in.
	// A requirement that lists none applies in every profile.
	Profiles []string

	// Retired is set when the requirement is no longer part of the
	// framework. A retired requirement applies nowhere.
	Retired bool

	// ReplacedBy is the id of the requirement that took the place of a
	// retired one, when the definition says.
	ReplacedBy string
}

// Reference is a document the definition of a framework refers to: one
// its controls are mapped to, or point at.
type Reference struct {
	// ID is what mappings and links name the reference by.
	ID string

	// Title is the name of the document.
	Title string

	// Version is the version of the document referred to.
	Version string

	// URL is where the document is.
	URL string

	// Description says what the document is.
	Description string
}

// Link points from a control to more about it.
type Link struct {
	// Rel says what the link is to the control (reference, related).
	Rel string

	// Href is where it points: a URL, or a reference of the framework
	// when it is a fragment (#id).
	Href string

	// Text is the label of the link.
	Text string
}

// Mapping relates a control to entries of a reference of the framework.
type Mapping struct {
	// Reference is the id of the reference.
	Reference string

	// Entries are the ids of the entries in the reference.
	Entries []string

	// Remarks say how they are related.
	Remarks string
}

// Reference returns the reference with the given id, nil when the
// framework has none.
func (fw *Framework) Reference(id string) *Reference {
	for _, r := range fw.References {
		if r.ID == id {
			return r
		}
	}
	return nil
}

// Profile returns the profile with the given id, nil when the framework
// defines none.
func (fw *Framework) Profile(id string) *Profile {
	for _, p := range fw.Profiles {
		if p.ID == id {
			return p
		}
	}
	return nil
}

// Group returns the group with the given id, nil when the framework
// defines none.
func (fw *Framework) Group(id string) *Group {
	for _, g := range fw.Groups {
		if g.ID == id {
			return g
		}
	}
	return nil
}

// Control returns the control with the given id, nil when the framework
// has none. The id is compared as written.
func (fw *Framework) Control(id string) *Control {
	for _, c := range fw.Controls {
		if c.ID == id {
			return c
		}
	}
	return nil
}

// Requirement returns the requirement with the given id and the control it
// belongs to, nil when the framework has none. The id is compared as
// written.
func (fw *Framework) Requirement(id string) (*Requirement, *Control) {
	for _, c := range fw.Controls {
		for _, r := range c.Requirements {
			if r.ID == id {
				return r, c
			}
		}
	}
	return nil, nil
}

// Validate checks that the framework holds together: ids are set and
// unique, a control names a group the framework defines, a requirement
// names profiles it defines, and the levels are made of its profiles, each
// in one set at most. It returns every problem found, wrapped in
// ErrInvalidFramework.
func (fw *Framework) Validate() error {
	var errs []error
	fail := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(format, args...))
	}

	profiles := map[string]bool{}
	for i, p := range fw.Profiles {
		switch {
		case p.ID == "":
			fail("profile #%d has no id", i)
		case profiles[p.ID]:
			fail("profile %q is defined more than once", p.ID)
		}
		profiles[p.ID] = true
	}

	groups := map[string]bool{}
	for i, g := range fw.Groups {
		switch {
		case g.ID == "":
			fail("group #%d has no id", i)
		case groups[g.ID]:
			fail("group %q is defined more than once", g.ID)
		}
		groups[g.ID] = true
	}

	leveled := map[string]bool{}
	for i, set := range fw.Levels {
		for _, id := range set {
			switch {
			case !profiles[id]:
				fail("level set #%d names %q, which is not a profile of the framework", i, id)
			case leveled[id]:
				fail("profile %q is a level more than once", id)
			}
			leveled[id] = true
		}
	}

	controls := map[string]bool{}
	requirements := map[string]bool{}
	for i, c := range fw.Controls {
		switch {
		case c.ID == "":
			fail("control #%d has no id", i)
		case controls[c.ID]:
			fail("control %q is defined more than once", c.ID)
		}
		controls[c.ID] = true

		if c.Group != "" && !groups[c.Group] {
			fail("control %q is in group %q, which the framework does not define", c.ID, c.Group)
		}

		for j, r := range c.Requirements {
			switch {
			case r.ID == "":
				fail("requirement #%d of control %q has no id", j, c.ID)
			case requirements[r.ID]:
				fail("requirement %q is defined more than once", r.ID)
			}
			requirements[r.ID] = true

			for _, id := range r.Profiles {
				if !profiles[id] {
					fail("requirement %q applies in profile %q, which the framework does not define", r.ID, id)
				}
			}
		}
	}

	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrInvalidFramework, errors.Join(errs...))
}
