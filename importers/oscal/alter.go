// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package oscal

import (
	"fmt"
	"slices"

	oscal "github.com/defenseunicorns/go-oscal/src/types/oscal-1-2-3"
)

// A profile alters the controls it selects: it removes parameters,
// properties, links and parts from a control, and adds others to it. The
// removals of an alteration are applied before its additions.
//
//   - A removal names what goes by its id, name, class or namespace, or by
//     the kind of thing it is. What it names all has to match. Parts are
//     looked for at any depth of the control.
//   - An addition goes at the start or at the end of the control, which is
//     the default. One that names a part by id goes before or after it, or
//     at the start or the end of what the part holds. A title replaces the
//     one of the control.
//
// An alteration of a control the profile did not select does nothing. One
// that cannot be applied as written, as when the part it adds next to is
// not there, fails the profile.

// Where an addition goes.
const (
	positionBefore   = "before"
	positionAfter    = "after"
	positionStarting = "starting"
	positionEnding   = "ending"
)

// The kinds of things a removal names in by-item-name.
const (
	itemParam = "param"
	itemProp  = "prop"
	itemLink  = "link"
	itemPart  = "part"
)

// alterCatalog applies the alterations of a profile to the controls of
// the catalog it resolved to.
func alterCatalog(cat *oscal.Catalog, alters []oscal.Alteration) error {
	for i := range alters {
		alter := &alters[i]
		control := findControl(list(cat.Groups), list(cat.Controls), alter.ControlId)
		if control == nil {
			continue
		}
		for j := range list(alter.Removes) {
			if err := remove(control, &list(alter.Removes)[j]); err != nil {
				return fmt.Errorf("altering control %q: %w", alter.ControlId, err)
			}
		}
		for j := range list(alter.Adds) {
			if err := add(control, &list(alter.Adds)[j]); err != nil {
				return fmt.Errorf("altering control %q: %w", alter.ControlId, err)
			}
		}
	}
	return nil
}

// findControl returns the control of an id, at any depth.
func findControl(groups []oscal.Group, controls []oscal.Control, id string) *oscal.Control {
	for i := range controls {
		if controls[i].ID == id {
			return &controls[i]
		}
		if c := findControl(nil, list(controls[i].Controls), id); c != nil {
			return c
		}
	}
	for i := range groups {
		if c := findControl(list(groups[i].Groups), list(groups[i].Controls), id); c != nil {
			return c
		}
	}
	return nil
}

// removed tells if a removal names an item: one of a kind, with the id,
// name, class and namespace it has. An item with none of something a
// removal asks for is not named by it.
func removed(r *oscal.Removal, kind, id, name, class, ns string) bool {
	return (r.ByItemName == "" || r.ByItemName == kind) &&
		(r.ById == "" || r.ById == id) &&
		(r.ByName == "" || r.ByName == name) &&
		(r.ByClass == "" || r.ByClass == class) &&
		(r.ByNs == "" || r.ByNs == ns)
}

// remove takes out of a control what a removal names.
func remove(c *oscal.Control, r *oscal.Removal) error {
	if r.ByItemName == "" && r.ById == "" && r.ByName == "" && r.ByClass == "" && r.ByNs == "" {
		return fmt.Errorf("%w: a removal that names nothing", ErrUnsupportedProfile)
	}
	c.Params = filter(c.Params, func(p *oscal.Parameter) bool {
		// A parameter has no name or namespace
		return r.ByName == "" && r.ByNs == "" && removed(r, itemParam, p.ID, "", p.Class, "")
	})
	c.Props = filter(c.Props, func(p *oscal.Property) bool {
		return removed(r, itemProp, p.UUID, p.Name, p.Class, p.Ns)
	})
	c.Links = filter(c.Links, func(*oscal.Link) bool {
		// A link has nothing but its kind to be named by
		return r.ByItemName == itemLink && r.ById == "" && r.ByName == "" && r.ByClass == "" && r.ByNs == ""
	})
	c.Parts = removeParts(c.Parts, r)
	return nil
}

// removeParts takes the parts a removal names out of a list, and out of
// the parts left in it.
func removeParts(parts *[]oscal.Part, r *oscal.Removal) *[]oscal.Part {
	parts = filter(parts, func(p *oscal.Part) bool {
		return removed(r, itemPart, p.ID, p.Name, p.Class, p.Ns)
	})
	for i := range list(parts) {
		(*parts)[i].Parts = removeParts((*parts)[i].Parts, r)
	}
	return parts
}

// filter returns an optional list without the elements out says to take.
func filter[T any](l *[]T, out func(*T) bool) *[]T {
	if l == nil {
		return nil
	}
	kept := make([]T, 0, len(*l))
	for i := range *l {
		if !out(&(*l)[i]) {
			kept = append(kept, (*l)[i])
		}
	}
	if len(kept) == 0 {
		return nil
	}
	return &kept
}

// add puts in a control what an addition holds.
func add(c *oscal.Control, a *oscal.Addition) error {
	position := a.Position
	if position == "" {
		position = positionEnding
	}
	if !slices.Contains([]string{positionBefore, positionAfter, positionStarting, positionEnding}, position) {
		return fmt.Errorf("%w: an addition at position %q", ErrUnsupportedProfile, position)
	}

	// To the control itself. With nothing to be before or after of,
	// those are its start and its end.
	if a.ById == "" {
		start := position == positionBefore || position == positionStarting
		if a.Title != "" {
			c.Title = a.Title
		}
		c.Params = put(c.Params, list(a.Params), start)
		c.Props = put(c.Props, list(a.Props), start)
		c.Links = put(c.Links, list(a.Links), start)
		c.Parts = put(c.Parts, list(a.Parts), start)
		return nil
	}

	// Next to a parameter, or in it
	if at := slices.IndexFunc(list(c.Params), func(p oscal.Parameter) bool { return p.ID == a.ById }); at >= 0 {
		param := &(*c.Params)[at]
		switch position {
		case positionBefore:
			*c.Params = slices.Insert(*c.Params, at, list(a.Params)...)
		case positionAfter:
			*c.Params = slices.Insert(*c.Params, at+1, list(a.Params)...)
		default:
			param.Props = put(param.Props, list(a.Props), position == positionStarting)
			param.Links = put(param.Links, list(a.Links), position == positionStarting)
		}
		return nil
	}

	// Next to a part, or in it
	if c.Parts != nil && addToPart(c.Parts, a, position) {
		return nil
	}
	return fmt.Errorf("%w: an addition by the id %q, which nothing in the control has", ErrUnsupportedProfile, a.ById)
}

// addToPart puts an addition next to the part it names, or in it, looking
// for the part at any depth. It reports if the part was found.
func addToPart(parts *[]oscal.Part, a *oscal.Addition, position string) bool {
	for i := range *parts {
		part := &(*parts)[i]
		if part.ID != a.ById {
			if part.Parts != nil && addToPart(part.Parts, a, position) {
				return true
			}
			continue
		}
		switch position {
		case positionBefore:
			*parts = slices.Insert(*parts, i, list(a.Parts)...)
		case positionAfter:
			*parts = slices.Insert(*parts, i+1, list(a.Parts)...)
		default:
			start := position == positionStarting
			part.Props = put(part.Props, list(a.Props), start)
			part.Links = put(part.Links, list(a.Links), start)
			part.Parts = put(part.Parts, list(a.Parts), start)
		}
		return true
	}
	return false
}

// put returns an optional list with elements added at its start or at its
// end.
func put[T any](l *[]T, items []T, start bool) *[]T {
	if len(items) == 0 {
		return l
	}
	var ret []T
	if start {
		ret = append(append(ret, items...), list(l)...)
	} else {
		ret = append(append(ret, list(l)...), items...)
	}
	return &ret
}
