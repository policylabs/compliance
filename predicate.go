// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package compliance

import (
	"maps"
	"time"

	intoto "github.com/in-toto/attestation/go/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	v0 "github.com/policylabs/compliance/api/v0"
)

// Predicate returns the report as the predicate of an attestation of the
// check, of the type v0.PredicateType: what was found of every control of
// the framework and the assessments it was found from. The checker is the
// tool that did the check, and the time when it did.
//
// What was checked is not in the predicate: the subject of the report is
// to be the subject of the statement.
//
// All the outcome was drawn from is in it, and only that: the assessments
// set aside (unmatched, of other subjects, superseded) are left out. One
// that names no attestation as its source is reported without one, so a
// reader can tell a status that nobody else answers for.
func (r *Report) Predicate(checker *v0.Checker, checked time.Time) *v0.Report {
	if r == nil {
		return nil
	}
	predicate := &v0.Report{
		Checker:    proto.CloneOf(checker),
		Framework:  r.Framework.predicate(),
		Profile:    r.Profile,
		Status:     r.Status,
		Complete:   r.Complete,
		Parameters: proto.CloneOf(r.Parameters),
		Controls:   make([]*v0.Control, 0, len(r.Controls)),
	}
	if !checked.IsZero() {
		predicate.TimeChecked = timestamppb.New(checked)
	}
	for _, cr := range r.Controls {
		control := &v0.Control{
			Status:      cr.Status,
			Assessments: verdicts(cr.Assessments),
		}
		if cr.Control != nil {
			control.Id = cr.Control.ID
			control.Title = cr.Control.Title
			control.Class = r.Framework.ClassLabel(cr.Control.Class)
		}
		for _, ir := range cr.Items {
			item := &v0.Item{
				Status:      ir.Status,
				Inherited:   ir.Inherited,
				Assessments: verdicts(ir.Assessments),
			}
			if ir.Item != nil {
				item.Id = ir.Item.ID
				item.Text = ir.Item.Text
			}
			control.Items = append(control.Items, item)
		}
		predicate.Controls = append(predicate.Controls, control)
	}
	return predicate
}

// predicate returns the framework as a report names it.
func (fw *Framework) predicate() *v0.Framework {
	if fw == nil {
		return nil
	}
	ret := &v0.Framework{
		Id:      fw.ID,
		Title:   fw.Title,
		Version: fw.Version,
	}
	if fw.Definition == nil {
		return ret
	}
	ret.Definition = fw.Definition.descriptor()

	// The imports at any depth, each one once
	var walk func(d *Definition)
	walk = func(d *Definition) {
		for _, imported := range d.Imports {
			if imported == nil {
				continue
			}
			descriptor := imported.descriptor()
			known := false
			for _, have := range ret.GetImports() {
				if proto.Equal(have, descriptor) {
					known = true
					break
				}
			}
			if !known {
				ret.Imports = append(ret.Imports, descriptor)
			}
			walk(imported)
		}
	}
	walk(fw.Definition)
	return ret
}

// descriptor returns where the document of a definition is and its digest.
func (d *Definition) descriptor() *intoto.ResourceDescriptor {
	return &intoto.ResourceDescriptor{Uri: d.URI, Digest: maps.Clone(d.Digest)}
}

// verdicts returns the verdicts of assessments, as a report has them.
func verdicts(assessments []*Assessment) []*v0.Assessment {
	var ret []*v0.Assessment
	for _, e := range assessments {
		if e == nil || e.Assessment == nil {
			continue
		}
		ret = append(ret, proto.CloneOf(e.Assessment))
	}
	return ret
}
