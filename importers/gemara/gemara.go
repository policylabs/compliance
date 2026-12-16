// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

// Package gemara reads framework definitions written as gemara control
// catalogs (https://gemara.openssf.org) into the compliance model.
package gemara

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	gogemara "github.com/gemaraproj/go-gemara"

	"github.com/policylabs/compliance"
)

// Format is the format recorded in the definition of the frameworks read.
const Format = "gemara"

// ErrNotControlCatalog is the error of a document that is not a gemara
// control catalog.
var ErrNotControlCatalog = errors.New("not a gemara control catalog")

type options struct {
	levels [][]string
	uri    string
}

// Option changes how a catalog is read.
type Option func(*options)

// WithLevels declares which profiles of the framework are levels: ordered
// sets of profile ids in which each one contains the items of the
// ones before it. A gemara document cannot say it, so it is told beside
// it.
func WithLevels(levels ...[]string) Option {
	return func(o *options) {
		o.levels = levels
	}
}

// WithURI records the location the document was read from, which is what
// identifies the framework it defines.
func WithURI(uri string) Option {
	return func(o *options) {
		o.uri = uri
	}
}

// ParseFile reads the framework a gemara control catalog file defines,
// written as YAML or JSON. See Parse. When the path is a directory it is
// read as ParseDir does.
func ParseFile(path string, opts ...Option) (*compliance.Framework, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("reading framework file: %w", err)
	}
	if info.IsDir() {
		return ParseDir(path, opts...)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading framework file: %w", err)
	}
	return Parse(data, opts...)
}

// Parse reads the framework a gemara control catalog defines, written as
// YAML or JSON. The definition of the framework records the digest of the
// data.
func Parse(data []byte, opts ...Option) (*compliance.Framework, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("%w: the document is empty", ErrNotControlCatalog)
	}
	catalog, err := gogemara.Decode[gogemara.ControlCatalog](data)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotControlCatalog, err)
	}
	fw, err := FromCatalog(catalog, opts...)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(data)
	fw.Definition.Digest = map[string]string{"sha256": hex.EncodeToString(sum[:])}
	return fw, nil
}

// FromCatalog returns the framework a parsed gemara control catalog
// defines. The framework is validated.
//
// The applicability groups of the catalog are the profiles of the
// framework, and its assessment requirements the items. Controls
// and items in the Retired state are marked retired. The mapping
// references of the catalog are the references of the framework, and the
// guidelines and the threats of a control its mappings to them.
//
// The references the catalog extends are the documents it builds upon, so
// they are recorded as the imports of its definition: what is said of a
// framework defined by one of them is said of this one too. One that names
// no reference of the catalog, or a reference with no URL, tells nothing
// to identify a framework by and is left out.
func FromCatalog(catalog *gogemara.ControlCatalog, opts ...Option) (*compliance.Framework, error) {
	o := &options{}
	for _, opt := range opts {
		opt(o)
	}
	if catalog == nil {
		return nil, fmt.Errorf("%w: no catalog", ErrNotControlCatalog)
	}
	if catalog.Metadata.Type != gogemara.ControlCatalogArtifact {
		return nil, fmt.Errorf("%w: the document is a gemara %s", ErrNotControlCatalog, catalog.Metadata.Type)
	}

	fw := &compliance.Framework{
		ID:          catalog.Metadata.Id,
		Title:       strings.TrimSpace(catalog.Title),
		Version:     catalog.Metadata.Version,
		Description: strings.TrimSpace(catalog.Metadata.Description),
		Definition:  &compliance.Definition{URI: o.uri, Format: Format},
		Levels:      o.levels,
	}

	for i := range catalog.Metadata.ApplicabilityGroups {
		g := &catalog.Metadata.ApplicabilityGroups[i]
		fw.Profiles = append(fw.Profiles, &compliance.Profile{
			ID:          g.Id,
			Title:       strings.TrimSpace(g.Title),
			Description: strings.TrimSpace(g.Description),
		})
	}

	for i := range catalog.Metadata.MappingReferences {
		ref := &catalog.Metadata.MappingReferences[i]
		fw.References = append(fw.References, &compliance.Reference{
			ID:          ref.Id,
			Title:       strings.TrimSpace(ref.Title),
			Version:     ref.Version,
			URL:         ref.Url,
			Description: strings.TrimSpace(ref.Description),
		})
	}
	fw.Definition.Imports = extended(catalog)

	for i := range catalog.Groups {
		g := &catalog.Groups[i]
		fw.Classes = append(fw.Classes, &compliance.Class{
			ID:          g.Id,
			Title:       strings.TrimSpace(g.Title),
			Description: strings.TrimSpace(g.Description),
		})
	}

	for i := range catalog.Controls {
		c := &catalog.Controls[i]
		control := &compliance.Control{
			ID:        c.Id,
			Title:     strings.TrimSpace(c.Title),
			Objective: strings.TrimSpace(c.Objective),
			Class:     c.Group,
			Retired:   c.State == gogemara.LifecycleRetired,
		}
		if c.ReplacedBy != nil {
			control.ReplacedBy = c.ReplacedBy.EntryId
		}
		// The guidelines and the threats a control is mapped to
		for _, mappings := range [][]gogemara.MultiEntryMapping{c.Guidelines, c.Threats} {
			for k := range mappings {
				m := &mappings[k]
				mapping := &compliance.Mapping{Reference: m.ReferenceId, Remarks: strings.TrimSpace(m.Remarks)}
				for _, entry := range m.Entries {
					mapping.Entries = append(mapping.Entries, entry.ReferenceId)
				}
				control.Mappings = append(control.Mappings, mapping)
			}
		}
		for j := range c.AssessmentRequirements {
			r := &c.AssessmentRequirements[j]
			item := &compliance.Item{
				ID:             r.Id,
				Text:           strings.TrimSpace(r.Text),
				Recommendation: strings.TrimSpace(r.Recommendation),
				Profiles:       r.Applicability,
				Retired:        r.State == gogemara.LifecycleRetired,
			}
			if r.ReplacedBy != nil {
				item.ReplacedBy = r.ReplacedBy.EntryId
			}
			control.Items = append(control.Items, item)
		}
		fw.Controls = append(fw.Controls, control)
	}

	if err := fw.Validate(); err != nil {
		return nil, err
	}
	return fw, nil
}

// extended returns the definitions of the documents a catalog extends:
// those of its mapping references its extends list names.
func extended(catalog *gogemara.ControlCatalog) []*compliance.Definition {
	var ret []*compliance.Definition
	for i := range catalog.Extends {
		for j := range catalog.Metadata.MappingReferences {
			ref := &catalog.Metadata.MappingReferences[j]
			if ref.Id == catalog.Extends[i].ReferenceId && ref.Url != "" {
				ret = append(ret, &compliance.Definition{URI: ref.Url})
				break
			}
		}
	}
	return ret
}
