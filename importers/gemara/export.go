// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package gemara

import (
	"slices"

	gogemara "github.com/gemaraproj/go-gemara"

	"github.com/policylabs/compliance"
)

// ToCatalog returns a framework as a gemara control catalog: the inverse
// of FromCatalog. It is how a framework read from another format, an
// OSCAL catalog or profile, is kept as a gemara document.
//
// The profiles of the framework are the applicability groups of the
// catalog, its items the assessment requirements and its
// references the mapping references. Retired controls and items
// are in the Retired state and the others in the Active one. The
// references its definition imports are the ones the catalog extends.
//
// A catalog says less than a framework, and some of it differently:
//
//   - The mappings of a control are all written as guidelines: a framework
//     does not tell the threats a control is mapped to from them.
//   - The guidance and the links of a control have no place in a catalog,
//     and neither do the levels of the framework. They are left out.
//   - The groups of a catalog are not nested: a class is written as a
//     group without the one it is in.
//
// Of the metadata, the id, the version and the description come from the
// framework. The rest is the caller's to set: the version of gemara the
// document conforms to, its author and its date.
func ToCatalog(fw *compliance.Framework) *gogemara.ControlCatalog {
	if fw == nil {
		return nil
	}
	catalog := &gogemara.ControlCatalog{
		Title: fw.Title,
		Metadata: gogemara.Metadata{
			Id:          fw.ID,
			Type:        gogemara.ControlCatalogArtifact,
			Version:     fw.Version,
			Description: fw.Description,
		},
	}

	for _, p := range fw.Profiles {
		catalog.Metadata.ApplicabilityGroups = append(catalog.Metadata.ApplicabilityGroups, gogemara.Group{
			Id: p.ID, Title: p.Title, Description: p.Description,
		})
	}
	for _, ref := range fw.References {
		catalog.Metadata.MappingReferences = append(catalog.Metadata.MappingReferences, gogemara.MappingReference{
			Id: ref.ID, Title: ref.Title, Version: ref.Version, Description: ref.Description, Url: ref.URL,
		})
		if imports(fw.Definition, ref.URL) {
			catalog.Extends = append(catalog.Extends, gogemara.ArtifactMapping{ReferenceId: ref.ID})
		}
	}
	for _, g := range fw.Classes {
		catalog.Groups = append(catalog.Groups, gogemara.Group{
			Id: g.ID, Title: g.Title, Description: g.Description,
		})
	}

	for _, c := range fw.Controls {
		control := gogemara.Control{
			Id:         c.ID,
			Title:      c.Title,
			Objective:  c.Objective,
			Group:      c.Class,
			State:      lifecycle(c.Retired),
			ReplacedBy: replacedBy(c.ReplacedBy),
		}
		for _, m := range c.Mappings {
			mapping := gogemara.MultiEntryMapping{ReferenceId: m.Reference, Remarks: m.Remarks}
			for _, entry := range m.Entries {
				mapping.Entries = append(mapping.Entries, gogemara.ArtifactMapping{ReferenceId: entry})
			}
			control.Guidelines = append(control.Guidelines, mapping)
		}
		for _, r := range c.Items {
			control.AssessmentRequirements = append(control.AssessmentRequirements, gogemara.AssessmentRequirement{
				Id:             r.ID,
				Text:           r.Text,
				Applicability:  r.Profiles,
				Recommendation: r.Recommendation,
				State:          lifecycle(r.Retired),
				ReplacedBy:     replacedBy(r.ReplacedBy),
			})
		}
		catalog.Controls = append(catalog.Controls, control)
	}
	return catalog
}

// imports reports whether a definition directly imports the document at a
// URI.
func imports(d *compliance.Definition, uri string) bool {
	return d != nil && uri != "" && slices.ContainsFunc(d.Imports, func(imported *compliance.Definition) bool {
		return imported != nil && imported.URI == uri
	})
}

// lifecycle returns the state of a control or an item.
func lifecycle(retired bool) gogemara.Lifecycle {
	if retired {
		return gogemara.LifecycleRetired
	}
	return gogemara.LifecycleActive
}

// replacedBy returns the mapping to the entry that replaces another, nil
// when nothing does.
func replacedBy(id string) *gogemara.EntryMapping {
	if id == "" {
		return nil
	}
	return &gogemara.EntryMapping{EntryId: id}
}
