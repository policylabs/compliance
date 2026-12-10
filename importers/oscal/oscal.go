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
//     The guidance of the control itself is its guidance.
//   - In a control with none nested, each part with prose and no parts of
//     its own is a requirement. An objective part is the objective of the
//     control, and a recommendation part is the recommendation of the
//     requirement before it.
//   - A requirement keeps its id when it starts with the control's.
//     Otherwise it is numbered in the control: <control>.01, <control>.02.
//
// The links of a control are kept, and the resources of the back matter,
// which they point at, are the references of the framework.
//
// OSCAL catalogs have no profiles, so every requirement applies everywhere.
// Catalogs of any OSCAL 1.x version are read, written as JSON.
//
// An OSCAL profile document selects controls from the catalogs it imports.
// ParseProfile reads the framework one defines: the controls it selects.
package oscal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	oscal "github.com/defenseunicorns/go-oscal/src/types/oscal-1-2-3"

	"github.com/policylabs/compliance"
)

// Format is the format recorded in the definition of the frameworks read.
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
	partOverview       = "overview"
)

// document is an OSCAL document holding a catalog. Documents of any 1.x
// version are read into the types of the latest: fields they lack stay
// empty and those the types do not know are ignored.
type document struct {
	Catalog *oscal.Catalog `json:"catalog"`
}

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
// framework is validated and its definition records the digest of the data.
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
	return toFramework(cat, &cat.Metadata, &compliance.Definition{
		URI:    o.uri,
		Format: Format,
		Digest: map[string]string{"sha256": hex.EncodeToString(sum[:])},
	})
}

// toFramework reads the framework a catalog defines. The framework is
// named by the metadata, which is not always the catalog's own: a profile
// names the framework it selects from the catalogs it imports.
func toFramework(cat *oscal.Catalog, meta *oscal.Metadata, source *compliance.Definition) (*compliance.Framework, error) {
	fw := &compliance.Framework{
		ID:         slugify(meta.Title),
		Title:      strings.TrimSpace(meta.Title),
		Version:    meta.Version,
		Definition: source,
	}

	// The resources of the back matter are what the links of the
	// controls point at
	if cat.BackMatter != nil {
		for _, resource := range list(cat.BackMatter.Resources) {
			ref := &compliance.Reference{
				ID:          resource.UUID,
				Title:       strings.TrimSpace(resource.Title),
				Description: strings.TrimSpace(resource.Description),
			}
			for _, link := range list(resource.Rlinks) {
				if link.Href != "" {
					ref.URL = link.Href
					break
				}
			}
			fw.References = append(fw.References, ref)
		}
	}

	for i := range list(cat.Groups) {
		addGroup(fw, &list(cat.Groups)[i])
	}
	if controls := list(cat.Controls); len(controls) > 0 {
		fw.Groups = append(fw.Groups, &compliance.Group{ID: ungrouped, Title: fw.Title})
		for i := range controls {
			fw.Controls = append(fw.Controls, toControl(ungrouped, &controls[i]))
		}
	}

	if err := fw.Validate(); err != nil {
		return nil, err
	}
	return fw, nil
}

// list returns the elements of an optional list of an OSCAL document.
func list[T any](l *[]T) []T {
	if l == nil {
		return nil
	}
	return *l
}

// addGroup adds a group and its controls to the framework. The groups of a
// framework are flat, so a nested group becomes one of its own.
func addGroup(fw *compliance.Framework, g *oscal.Group) {
	fw.Groups = append(fw.Groups, &compliance.Group{
		ID:          g.ID,
		Title:       strings.TrimSpace(g.Title),
		Description: g.Class,
	})
	for i := range list(g.Controls) {
		fw.Controls = append(fw.Controls, toControl(g.ID, &list(g.Controls)[i]))
	}
	for i := range list(g.Groups) {
		addGroup(fw, &list(g.Groups)[i])
	}
}

// toControl reads a control of the catalog and its requirements.
func toControl(groupID string, c *oscal.Control) *compliance.Control {
	ret := &compliance.Control{
		ID:    c.ID,
		Title: strings.TrimSpace(c.Title),
		Group: groupID,
	}
	for _, l := range list(c.Links) {
		ret.Links = append(ret.Links, &compliance.Link{Rel: l.Rel, Href: l.Href, Text: strings.TrimSpace(l.Text)})
	}

	// Nested controls are the requirements, and the statement of the
	// control is its objective.
	if nested := list(c.Controls); len(nested) > 0 {
		for _, p := range list(c.Parts) {
			switch {
			case (p.Name == partStatement || p.Name == partObjective) && ret.Objective == "":
				ret.Objective = strings.TrimSpace(p.Prose)
			case p.Name == partGuidance || p.Name == partOverview:
				ret.Guidance = strings.TrimSpace(ret.Guidance + "\n\n" + strings.TrimSpace(p.Prose))
			}
		}
		for i := range nested {
			ret.Requirements = append(ret.Requirements, toRequirement(c.ID, i+1, &nested[i]))
		}
		return ret
	}

	// Otherwise the requirements are the parts that have prose and no
	// parts of their own.
	eachPart(c, func(p *oscal.Part, role partRole, n int) {
		prose := strings.TrimSpace(p.Prose)
		switch role {
		case roleObjective:
			ret.Objective = prose
		case roleRecommendation:
			ret.Requirements[len(ret.Requirements)-1].Recommendation = prose
		case roleRequirement:
			ret.Requirements = append(ret.Requirements, &compliance.Requirement{
				ID:   requirementID(c.ID, p.ID, n),
				Text: prose,
			})
		}
	})
	return ret
}

// partRole is what a part of a control with no controls nested is read as.
type partRole int

const (
	roleObjective partRole = iota
	roleRecommendation
	roleRequirement
)

// eachPart calls fn with each part of a control that is read into the
// framework and what it is read as. A requirement comes with its number
// in the control, which is its place among the requirements.
//
// A part that records what it is in its catalog stays that, whatever a
// profile removed or added before it: a requirement keeps its number, and
// a recommendation is not read as a requirement when the one it was of is
// gone. See pinRequirementIDs.
func eachPart(c *oscal.Control, fn func(p *oscal.Part, role partRole, n int)) {
	// The numbers recorded are taken
	taken := map[int]struct{}{}
	var collect func(parts []oscal.Part)
	collect = func(parts []oscal.Part) {
		for i := range parts {
			if n := pinnedNumber(&parts[i]); n > 0 {
				taken[n] = struct{}{}
			}
			collect(list(parts[i].Parts))
		}
	}
	collect(list(c.Parts))

	next, requirements, objective := 0, 0, false
	var walk func(parts []oscal.Part)
	walk = func(parts []oscal.Part) {
		for i := range parts {
			p := &parts[i]
			prose := strings.TrimSpace(p.Prose)
			switch {
			case len(list(p.Parts)) > 0:
				if (p.Name == partObjective || p.Name == partStatement) && !objective {
					objective = prose != ""
					fn(p, roleObjective, 0)
				}
				walk(list(p.Parts))
			case p.Name == partObjective && !objective:
				objective = prose != ""
				fn(p, roleObjective, 0)
			case p.Name == partRecommendation && requirements > 0 && pinnedNumber(p) == 0:
				fn(p, roleRecommendation, 0)
			case hasProperty(p.Props, propRecommendation):
				// The recommendation of a requirement a profile removed
			case prose != "":
				requirements++
				n := pinnedNumber(p)
				if n == 0 {
					for next++; ; next++ {
						if _, ok := taken[next]; !ok {
							break
						}
					}
					n = next
				}
				fn(p, roleRequirement, n)
			}
		}
	}
	walk(list(c.Parts))
}

// hasProperty tells if a list of properties has one of the importer.
func hasProperty(props *[]oscal.Property, name string) bool {
	for _, prop := range list(props) {
		if prop.Ns == propNamespace && prop.Name == name {
			return true
		}
	}
	return false
}

// pinnedNumber returns the number recorded in a part as the one it has as
// a requirement, or zero.
func pinnedNumber(p *oscal.Part) int {
	for _, prop := range list(p.Props) {
		if prop.Ns == propNamespace && prop.Name == propRequirementNumber {
			if n, err := strconv.Atoi(prop.Value); err == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}

// toRequirement reads a control nested in another as a requirement of it:
// its statement is the text, its guidance the recommendation. One with no
// statement takes its title as the text.
func toRequirement(controlID string, n int, sub *oscal.Control) *compliance.Requirement {
	ret := &compliance.Requirement{ID: requirementID(controlID, sub.ID, n)}
	// A profile may have left out the controls before this one: it then
	// keeps the id it has in the catalog. See pinRequirementIDs.
	for _, prop := range list(sub.Props) {
		if prop.Ns == propNamespace && prop.Name == propRequirementID && prop.Value != "" {
			ret.ID = prop.Value
		}
	}
	for _, p := range list(sub.Parts) {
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
