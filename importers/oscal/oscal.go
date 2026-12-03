// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

// Package oscal reads framework definitions written as OSCAL catalogs
// (https://pages.nist.gov/OSCAL) into the compliance model.
//
// An OSCAL catalog has no requirements of its own: they are read out of
// its controls, by the rules the Carabiner platform converts catalogs
// with, so a catalog gets the same requirement ids here and there:
//
//   - The groups of the catalog are the groups of the framework. A group
//     nested in another becomes a group of its own. Controls outside any
//     group go in one called "catalog".
//   - The controls nested in a control are its requirements: the
//     statement part of each is the text, its guidance the
//     recommendation, and the statement of the control is its objective.
//   - In a control with none nested, each part with prose and no parts of
//     its own is a requirement. An objective part is the objective of the
//     control, and a recommendation part is the recommendation of the
//     requirement before it.
//   - A requirement keeps its id when it starts with the control's.
//     Otherwise it is numbered in the control: <control>.01, <control>.02.
//
// OSCAL catalogs have no profiles, so every requirement applies everywhere.
// Only catalogs written as JSON are read. OSCAL profile documents, which
// select controls from a catalog, are not.
package oscal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/policylabs/compliance"
)

// Format is the format recorded in the source of the frameworks read.
const Format = "oscal"

// ungrouped is the id of the group given to the controls of a catalog that
// are in none.
const ungrouped = "catalog"

// ErrNotCatalog is the error of a document that is not an OSCAL catalog.
var ErrNotCatalog = errors.New("not an OSCAL catalog")

// Names of the OSCAL parts the importer reads.
const (
	partStatement      = "statement"
	partObjective      = "objective"
	partGuidance       = "guidance"
	partRecommendation = "recommendation"
)

// The subset of an OSCAL catalog that is read.
type (
	document struct {
		Catalog *catalog `json:"catalog"`
	}

	catalog struct {
		Metadata metadata  `json:"metadata"`
		Groups   []group   `json:"groups"`
		Controls []control `json:"controls"`
	}

	metadata struct {
		Title   string `json:"title"`
		Version string `json:"version"`
	}

	group struct {
		ID       string    `json:"id"`
		Class    string    `json:"class"`
		Title    string    `json:"title"`
		Controls []control `json:"controls"`
		Groups   []group   `json:"groups"`
	}

	control struct {
		ID       string    `json:"id"`
		Title    string    `json:"title"`
		Parts    []part    `json:"parts"`
		Controls []control `json:"controls"`
	}

	part struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		Prose string `json:"prose"`
		Parts []part `json:"parts"`
	}
)

type options struct {
	uri string
}

// Option changes how a catalog is read.
type Option func(*options)

// WithURI records the location the document was read from, which is what
// identifies the framework it defines.
func WithURI(uri string) Option {
	return func(o *options) {
		o.uri = uri
	}
}

// IsCatalog reports if the data is an OSCAL catalog written as JSON: an
// object with a "catalog" key.
func IsCatalog(data []byte) bool {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var probe struct {
		Catalog json.RawMessage `json:"catalog"`
	}
	return json.Unmarshal(trimmed, &probe) == nil && len(probe.Catalog) > 0
}

// ParseFile reads the framework an OSCAL catalog file defines. See Parse.
func ParseFile(path string, opts ...Option) (*compliance.Framework, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading framework file: %w", err)
	}
	return Parse(data, opts...)
}

// Parse reads the framework an OSCAL catalog defines, written as JSON. The
// framework is validated and its source records the digest of the data.
//
// The id of the framework is made from the title of the catalog, not from
// its uuid.
func Parse(data []byte, opts ...Option) (*compliance.Framework, error) {
	o := &options{}
	for _, opt := range opts {
		opt(o)
	}
	if !IsCatalog(data) {
		return nil, ErrNotCatalog
	}
	var doc document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotCatalog, err)
	}
	if doc.Catalog == nil {
		return nil, ErrNotCatalog
	}
	cat := doc.Catalog

	sum := sha256.Sum256(data)
	fw := &compliance.Framework{
		ID:      slugify(cat.Metadata.Title),
		Title:   strings.TrimSpace(cat.Metadata.Title),
		Version: cat.Metadata.Version,
		Source: &compliance.Source{
			URI:    o.uri,
			Format: Format,
			Digest: map[string]string{"sha256": hex.EncodeToString(sum[:])},
		},
	}

	for i := range cat.Groups {
		addGroup(fw, &cat.Groups[i])
	}
	if len(cat.Controls) > 0 {
		fw.Groups = append(fw.Groups, &compliance.Group{ID: ungrouped, Title: fw.Title})
		for i := range cat.Controls {
			fw.Controls = append(fw.Controls, toControl(ungrouped, &cat.Controls[i]))
		}
	}

	if err := fw.Validate(); err != nil {
		return nil, err
	}
	return fw, nil
}

// addGroup adds a group and its controls to the framework. The groups of a
// framework are flat, so a nested group becomes one of its own.
func addGroup(fw *compliance.Framework, g *group) {
	fw.Groups = append(fw.Groups, &compliance.Group{
		ID:          g.ID,
		Title:       strings.TrimSpace(g.Title),
		Description: g.Class,
	})
	for i := range g.Controls {
		fw.Controls = append(fw.Controls, toControl(g.ID, &g.Controls[i]))
	}
	for i := range g.Groups {
		addGroup(fw, &g.Groups[i])
	}
}

// toControl reads a control of the catalog and its requirements.
func toControl(groupID string, c *control) *compliance.Control {
	ret := &compliance.Control{
		ID:    c.ID,
		Title: strings.TrimSpace(c.Title),
		Group: groupID,
	}

	// Nested controls are the requirements, and the statement of the
	// control is its objective.
	if len(c.Controls) > 0 {
		for i := range c.Parts {
			p := &c.Parts[i]
			if (p.Name == partStatement || p.Name == partObjective) && ret.Objective == "" {
				ret.Objective = strings.TrimSpace(p.Prose)
			}
		}
		for i := range c.Controls {
			ret.Requirements = append(ret.Requirements, toRequirement(c.ID, i+1, &c.Controls[i]))
		}
		return ret
	}

	// Otherwise the requirements are the parts that have prose and no
	// parts of their own.
	n := 0
	var walk func(parts []part)
	walk = func(parts []part) {
		for i := range parts {
			p := &parts[i]
			prose := strings.TrimSpace(p.Prose)
			switch {
			case len(p.Parts) > 0:
				if (p.Name == partObjective || p.Name == partStatement) && ret.Objective == "" {
					ret.Objective = prose
				}
				walk(p.Parts)
			case p.Name == partObjective && ret.Objective == "":
				ret.Objective = prose
			case p.Name == partRecommendation && len(ret.Requirements) > 0:
				ret.Requirements[len(ret.Requirements)-1].Recommendation = prose
			case prose != "":
				n++
				ret.Requirements = append(ret.Requirements, &compliance.Requirement{
					ID:   requirementID(c.ID, p.ID, n),
					Text: prose,
				})
			}
		}
	}
	walk(c.Parts)
	return ret
}

// toRequirement reads a control nested in another as a requirement of it:
// its statement is the text, its guidance the recommendation. One with no
// statement takes its title as the text.
func toRequirement(controlID string, n int, sub *control) *compliance.Requirement {
	ret := &compliance.Requirement{ID: requirementID(controlID, sub.ID, n)}
	for i := range sub.Parts {
		p := &sub.Parts[i]
		switch p.Name {
		case partStatement:
			ret.Text = strings.TrimSpace(p.Prose)
		case partGuidance, partRecommendation:
			ret.Recommendation = strings.TrimSpace(p.Prose)
		}
	}
	if ret.Text == "" {
		ret.Text = strings.TrimSpace(sub.Title)
	}
	return ret
}

// requirementID returns the id of the nth requirement of a control: the
// one the catalog gives it when it starts with the control's, and
// otherwise the control's followed by the number.
func requirementID(controlID, id string, n int) string {
	if id == "" || !strings.HasPrefix(id, controlID) {
		return fmt.Sprintf("%s.%02d", controlID, n)
	}
	return id
}

// slugify makes an id from a title: lowercase letters and digits, with a
// dash for each run of anything else.
func slugify(title string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(title) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		case !dash && b.Len() > 0:
			b.WriteByte('-')
			dash = true
		}
	}
	if s := strings.TrimSuffix(b.String(), "-"); s != "" {
		return s
	}
	return "framework"
}
