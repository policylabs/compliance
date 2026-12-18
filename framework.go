// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package compliance

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ErrInvalidFramework is the error of a framework that does not hold
// together: see Framework.Validate.
var ErrInvalidFramework = errors.New("invalid framework")

// Framework is the definition of a compliance framework: the controls a
// subject is to meet and, for each one, the items that are verified
// to tell if it does.
type Framework struct {
	// ID is the identifier the definition gives itself (osps-baseline).
	// It is not what identifies the framework when matching evaluation
	// results to it: that is where the definition was read from, see
	// Definition.
	ID string `json:"id"`

	// Title is the name of the framework.
	Title string `json:"title,omitempty"`

	// Version is the version string of the definition, as its author
	// wrote it.
	Version string `json:"version,omitempty"`

	// Description says what the framework is for.
	Description string `json:"description,omitempty"`

	// Definition is the document the framework was read from. Nil when
	// it was not read from one.
	Definition *Definition `json:"definition,omitempty"`

	// Profiles are the subsets of the framework that can be asked for on
	// their own (maturity-1). An item lists the profiles it
	// applies in.
	Profiles []*Profile `json:"profiles,omitempty"`

	// Levels are the profiles that are levels: ordered sets in which
	// each profile contains the items of the ones before it. A
	// framework may have more than one set, each ordered on its own, and
	// a profile is in one set at most.
	Levels [][]string `json:"levels,omitempty"`

	// Classes are the sections the controls are organized in.
	Classes []*Class `json:"classes,omitempty"`

	// Controls are the controls of the framework, in the order of its
	// definition.
	Controls []*Control `json:"controls,omitempty"`

	// References are the documents the definition refers to, which the
	// mappings and the links of its controls name.
	References []*Reference `json:"references,omitempty"`
}

// Definition is the document a framework was read from.
type Definition struct {
	// URI is the location of the document. It is what identifies the
	// framework: two definitions read from the same URI are the same
	// framework, whatever they call themselves.
	URI string `json:"uri,omitempty"`

	// Digest is the digest of the document as it was read, by algorithm.
	Digest map[string]string `json:"digest,omitempty"`

	// Format is the format the document was written in.
	Format string `json:"format,omitempty"`

	// Imports are the documents the definition was put together from,
	// when it is not all in one: the catalogs an OSCAL profile selects
	// its controls from and the profiles between them, the catalogs a
	// gemara one extends, and the files of a gemara catalog that is split
	// over a directory. The controls of the framework are theirs, so what
	// is said of a framework defined by one of them is said of this one
	// too.
	Imports []*Definition `json:"imports,omitempty"`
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
	// ID is what items and callers name the profile by.
	ID string `json:"id"`

	// Title is the name of the profile.
	Title string `json:"title,omitempty"`

	// Description says what the profile is for.
	Description string `json:"description,omitempty"`
}

// Class is a section of a framework, named as policies name it: what a
// gemara catalog calls a group or a family, and an OSCAL one a group. It
// only organizes controls: nothing can be asked to meet a class.
type Class struct {
	// ID is what controls name the class by.
	ID string `json:"id"`

	// Title is the name of the class.
	Title string `json:"title,omitempty"`

	// Description says what the controls of the class have in common.
	Description string `json:"description,omitempty"`

	// Parent is the id of the class this one is nested in, empty for a
	// class at the top of the framework. A control names the class it is
	// in directly; the ones above it are found from here, see ClassPath.
	// It is left out of the class written as JSON when there is none.
	Parent string `json:"parent,omitempty"`
}

// Control is a safeguard with an objective, met when its items are.
type Control struct {
	// ID identifies the control in the framework (OSPS-AC-03).
	ID string `json:"id"`

	// Title is the name of the control.
	Title string `json:"title,omitempty"`

	// Objective is the statement of what the control is to achieve.
	Objective string `json:"objective,omitempty"`

	// Class is the id of the class the control belongs to.
	Class string `json:"class,omitempty"`

	// Retired is set when the control is no longer part of the
	// framework. Nothing is owed for a retired control.
	Retired bool `json:"retired,omitempty"`

	// ReplacedBy is the id of the control that took the place of a
	// retired one, when the definition says.
	ReplacedBy string `json:"replacedBy,omitempty"`

	// The rest is what the definition says of the control for those who
	// read it. None of it changes what is owed for the control.

	// Guidance is the discussion of the control in the definition: what
	// it is about and how it is meant, beyond what its items ask.
	Guidance string `json:"guidance,omitempty"`

	// Links point to more about the control.
	Links []*Link `json:"links,omitempty"`

	// Mappings tell which entries of other documents the control is
	// related to: the references of the framework.
	Mappings []*Mapping `json:"mappings,omitempty"`

	// Items are the conditions verified to tell if the control
	// is met.
	Items []*Item `json:"items,omitempty"`
}

// Item is a condition of a control that an evaluation can verify. It is
// the unit compliance is told by, named as policies name it: what a gemara
// catalog calls an assessment requirement of a control, and what an OSCAL
// one writes as a part of it.
type Item struct {
	// ID identifies the item in the framework (OSPS-AC-03.01).
	ID string `json:"id"`

	// Text is the body of the item.
	Text string `json:"text,omitempty"`

	// Recommendation is the definition's advice on meeting it.
	Recommendation string `json:"recommendation,omitempty"`

	// Profiles are the ids of the profiles the item applies in.
	// An item that lists none applies in every profile.
	Profiles []string `json:"profiles,omitempty"`

	// Retired is set when the item is no longer part of the
	// framework. A retired item applies nowhere.
	Retired bool `json:"retired,omitempty"`

	// ReplacedBy is the id of the item that took the place of a
	// retired one, when the definition says.
	ReplacedBy string `json:"replacedBy,omitempty"`
}

// Reference is a document the definition of a framework refers to: one
// its controls are mapped to, or point at.
type Reference struct {
	// ID is what mappings and links name the reference by.
	ID string `json:"id"`

	// Title is the name of the document.
	Title string `json:"title,omitempty"`

	// Version is the version of the document referred to.
	Version string `json:"version,omitempty"`

	// URL is where the document is.
	URL string `json:"url,omitempty"`

	// Description says what the document is.
	Description string `json:"description,omitempty"`
}

// Link points from a control to more about it.
type Link struct {
	// Rel says what the link is to the control (reference, related).
	Rel string `json:"rel,omitempty"`

	// Href is where it points: a URL, or a reference of the framework
	// when it is a fragment (#id).
	Href string `json:"href,omitempty"`

	// Text is the label of the link.
	Text string `json:"text,omitempty"`
}

// Mapping relates a control to entries of a reference of the framework.
type Mapping struct {
	// Reference is the id of the reference.
	Reference string `json:"reference"`

	// Entries are the ids of the entries in the reference.
	Entries []string `json:"entries,omitempty"`

	// Remarks say how they are related.
	Remarks string `json:"remarks,omitempty"`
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

// Class returns the class with the given id, nil when the framework
// defines none.
func (fw *Framework) Class(id string) *Class {
	for _, g := range fw.Classes {
		if g.ID == id {
			return g
		}
	}
	return nil
}

// ClassLabel returns a class as one string, the way it is written in the
// label of a control: the ids of the classes it is reached through, from
// the top, joined with dashes. For a class at the top it is its id. It is
// empty when the framework has no such class.
func (fw *Framework) ClassLabel(id string) string {
	path := fw.ClassPath(id)
	ids := make([]string, 0, len(path))
	for _, c := range path {
		ids = append(ids, c.ID)
	}
	return strings.Join(ids, "-")
}

// ClassPath returns the classes a class is reached through, from the one at
// the top of the framework down to the class itself. It is nil when the
// framework has no such class, and stops at a parent the framework does
// not define, or that was already walked.
func (fw *Framework) ClassPath(id string) []*Class {
	var path []*Class
	seen := map[string]bool{}
	for g := fw.Class(id); g != nil && !seen[g.ID]; g = fw.Class(g.Parent) {
		seen[g.ID] = true
		path = append(path, g)
		if g.Parent == "" {
			break
		}
	}
	slices.Reverse(path)
	return path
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

// Item returns the item with the given id and the control it
// belongs to, nil when the framework has none. The id is compared as
// written.
func (fw *Framework) Item(id string) (*Item, *Control) {
	for _, c := range fw.Controls {
		for _, r := range c.Items {
			if r.ID == id {
				return r, c
			}
		}
	}
	return nil, nil
}

// Validate checks that the framework holds together: ids are set and
// unique, a control names a class the framework defines, an item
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

	classes := map[string]bool{}
	for i, g := range fw.Classes {
		switch {
		case g.ID == "":
			fail("class #%d has no id", i)
		case classes[g.ID]:
			fail("class %q is defined more than once", g.ID)
		}
		classes[g.ID] = true
	}
	for _, g := range fw.Classes {
		switch {
		case g.Parent == "" || g.ID == "":
		case !classes[g.Parent]:
			fail("class %q is in class %q, which the framework does not define", g.ID, g.Parent)
		case fw.Class(fw.ClassPath(g.ID)[0].Parent) != nil:
			// The walk up stopped before the top: it came back to a
			// class it had been through
			fail("class %q is nested in itself", g.ID)
		}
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
	items := map[string]bool{}
	for i, c := range fw.Controls {
		switch {
		case c.ID == "":
			fail("control #%d has no id", i)
		case controls[c.ID]:
			fail("control %q is defined more than once", c.ID)
		}
		controls[c.ID] = true

		if c.Class != "" && !classes[c.Class] {
			fail("control %q is in class %q, which the framework does not define", c.ID, c.Class)
		}

		for j, r := range c.Items {
			switch {
			case r.ID == "":
				fail("item #%d of control %q has no id", j, c.ID)
			case items[r.ID]:
				fail("item %q is defined more than once", r.ID)
			}
			items[r.ID] = true

			for _, id := range r.Profiles {
				if !profiles[id] {
					fail("item %q applies in profile %q, which the framework does not define", r.ID, id)
				}
			}
		}
	}

	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrInvalidFramework, errors.Join(errs...))
}
