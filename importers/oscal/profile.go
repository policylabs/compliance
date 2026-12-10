// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package oscal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	oscal "github.com/defenseunicorns/go-oscal/src/types/oscal-1-2-3"

	"github.com/policylabs/compliance"
)

// An OSCAL profile selects controls from the catalogs, or the other
// profiles, it imports. Reading one resolves it: each import is fetched,
// the controls it selects are kept and the result of every import is put
// together as one framework.
//
//   - An import selects all the controls of what it imports, or those
//     listed by id or by pattern. A control nested in another is selected
//     by itself, unless the selection of its parent says to take its
//     children. Exclusions are applied after.
//   - The groups of the catalog are kept, without those left with no
//     controls. A nested control selected without its parent takes its
//     place in the group.
//   - Controls selected more than once, by two imports, are kept once.
//
//   - The alterations of a profile are applied to the controls it
//     selected: what it removes from a control and what it adds to it. See
//     alter.go.
//
// How a profile asks to merge what it imports is not followed: the
// structure of the catalogs is kept as it is. Nor are the values it sets
// for parameters, as parameters are not written into the text of the
// requirements.

// ErrNotProfile is the error of a document that is not an OSCAL profile.
var ErrNotProfile = errors.New("not an OSCAL profile")

// ErrUnsupportedProfile is the error of a profile that cannot be resolved
// to the framework it defines.
var ErrUnsupportedProfile = errors.New("unsupported OSCAL profile")

// maxImportDepth is how deep profiles importing profiles are followed.
const maxImportDepth = 8

// The properties that record what something is in the catalog: in a
// control nested in another, the id it has as a requirement of it, and in
// a part, its number among the requirements of its control or that it is
// the recommendation of one.
const (
	propNamespace         = "https://github.com/policylabs/compliance/ns/oscal"
	propRequirementID     = "requirement-id"
	propRequirementNumber = "requirement-number"
	propRecommendation    = "recommendation"
)

// selectChildren is the value of with-child-controls that selects the
// controls nested in the ones selected.
const selectChildren = "yes"

// Resolver fetches a document a profile imports, from the href the
// profile gives. Relative hrefs are relative to the profile.
type Resolver func(href string) (*Import, error)

// Import is a document a profile imports, as its resolver fetched it.
type Import struct {
	// Data is the document.
	Data []byte

	// URI is the location the document was fetched from, when it is one
	// that identifies it: it is recorded in the definition of the framework,
	// which an assessment of the document is then about too.
	URI string

	// Resolver fetches the imports of the document, for when it is a
	// profile itself. When nil they are fetched as its own were.
	Resolver Resolver
}

// profileDocument is an OSCAL document holding a profile.
type profileDocument struct {
	Profile *oscal.Profile `json:"profile"`
}

// IsProfile reports if the data is an OSCAL profile written as JSON: an
// object with a "profile" key.
func IsProfile(data []byte) bool {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var probe struct {
		Profile json.RawMessage `json:"profile"`
	}
	return json.Unmarshal(trimmed, &probe) == nil && len(probe.Profile) > 0
}

// ParseProfile reads the framework an OSCAL profile defines, written as
// JSON: the controls it selects from the documents it imports, which the
// resolver fetches. The framework is validated.
//
// The framework is named after the profile: its id is made from the title
// of the profile. Its definition is the profile, and records the documents it
// imports in turn: their digests and where they were fetched from.
func ParseProfile(data []byte, resolve Resolver, opts ...Option) (*compliance.Framework, error) {
	o := &options{}
	for _, opt := range opts {
		opt(o)
	}
	profile, err := readProfile(data)
	if err != nil {
		return nil, err
	}
	source := &compliance.Definition{URI: o.uri, Format: Format, Digest: digestOf(data)}
	cat, err := resolveProfile(profile, resolve, source, 0)
	if err != nil {
		return nil, err
	}

	if len(list(cat.Groups)) == 0 && len(list(cat.Controls)) == 0 {
		return nil, fmt.Errorf("%w: it selects no controls", ErrUnsupportedProfile)
	}

	return toFramework(cat, &profile.Metadata, source)
}

func digestOf(data []byte) map[string]string {
	sum := sha256.Sum256(data)
	return map[string]string{"sha256": hex.EncodeToString(sum[:])}
}

// readProfile reads a profile and checks it is one that can be resolved.
func readProfile(data []byte) (*oscal.Profile, error) {
	if !IsProfile(data) {
		return nil, ErrNotProfile
	}
	var doc profileDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotProfile, err)
	}
	if doc.Profile == nil {
		return nil, ErrNotProfile
	}
	if len(doc.Profile.Imports) == 0 {
		return nil, fmt.Errorf("%w: it imports nothing", ErrNotProfile)
	}
	return doc.Profile, nil
}

// resolveProfile returns the catalog of the controls a profile selects,
// and records the documents it imports in its definition.
func resolveProfile(profile *oscal.Profile, resolve Resolver, source *compliance.Definition, depth int) (*oscal.Catalog, error) {
	if depth > maxImportDepth {
		return nil, fmt.Errorf("%w: profiles import each other more than %d deep", ErrUnsupportedProfile, maxImportDepth)
	}
	if resolve == nil {
		return nil, errors.New("no resolver to fetch what the profile imports")
	}

	resolved := &oscal.Catalog{}
	for i := range profile.Imports {
		imp := &profile.Imports[i]
		href, err := importHref(profile, imp.Href)
		if err != nil {
			return nil, err
		}
		fetched, err := resolve(href)
		if err != nil {
			return nil, fmt.Errorf("fetching the import %q: %w", imp.Href, err)
		}
		if fetched == nil {
			return nil, fmt.Errorf("fetching the import %q: no document", imp.Href)
		}
		data, next := fetched.Data, fetched.Resolver
		if next == nil {
			next = resolve
		}
		imported := &compliance.Definition{URI: fetched.URI, Format: Format, Digest: digestOf(data)}
		source.Imports = append(source.Imports, imported)

		var cat *oscal.Catalog
		switch {
		case IsCatalog(data):
			var doc document
			if err := json.Unmarshal(data, &doc); err != nil || doc.Catalog == nil {
				return nil, fmt.Errorf("reading the import %q: %w", imp.Href, ErrNotCatalog)
			}
			cat = doc.Catalog
			pinRequirementIDs(list(cat.Groups), list(cat.Controls))
		case IsProfile(data):
			nested, err := readProfile(data)
			if err != nil {
				return nil, fmt.Errorf("reading the import %q: %w", imp.Href, err)
			}
			cat, err = resolveProfile(nested, next, imported, depth+1)
			if err != nil {
				return nil, fmt.Errorf("resolving the import %q: %w", imp.Href, err)
			}
		default:
			return nil, fmt.Errorf("the import %q is not an OSCAL catalog or profile", imp.Href)
		}

		sel, err := newSelection(imp)
		if err != nil {
			return nil, fmt.Errorf("import %q: %w", imp.Href, err)
		}
		mergeCatalog(resolved, sel.catalog(cat))
		mergeBackMatter(resolved, cat)
	}
	if profile.Modify != nil {
		if err := alterCatalog(resolved, list(profile.Modify.Alters)); err != nil {
			return nil, err
		}
	}
	return resolved, nil
}

// importHref returns where to fetch an import from. An href that is a
// fragment (#uuid) names a resource in the back matter of the profile,
// and the import is at a link of the resource: the first to a JSON
// document, or the first.
func importHref(profile *oscal.Profile, href string) (string, error) {
	if href == "" {
		return "", fmt.Errorf("%w: an import with no href", ErrNotProfile)
	}
	if !strings.HasPrefix(href, "#") {
		return href, nil
	}
	uuid := strings.TrimPrefix(href, "#")
	if profile.BackMatter != nil {
		for _, resource := range list(profile.BackMatter.Resources) {
			if resource.UUID != uuid {
				continue
			}
			links := list(resource.Rlinks)
			for _, link := range links {
				if link.Href != "" && strings.Contains(link.MediaType, "json") {
					return link.Href, nil
				}
			}
			for _, link := range links {
				if link.Href != "" {
					return link.Href, nil
				}
			}
			return "", fmt.Errorf("%w: the resource %q of the import has no link", ErrUnsupportedProfile, uuid)
		}
	}
	return "", fmt.Errorf("%w: no resource %q in the back matter for the import", ErrNotProfile, uuid)
}

// pinRequirementIDs records in the controls of a catalog what each of
// their requirements is: in a control nested in another, the id it has as
// a requirement of it, and in a part read as a requirement, its number.
//
// A requirement with no id of its own is numbered by its place in its
// control, which a profile changes when it leaves out a control, or
// removes or adds a part, before it. A requirement has to be the same one
// in a catalog and in the profiles made from it.
func pinRequirementIDs(groups []oscal.Group, controls []oscal.Control) {
	for i := range controls {
		nested := list(controls[i].Controls)
		for j := range nested {
			nested[j].Props = withProperty(nested[j].Props, propRequirementID,
				requirementID(controls[i].ID, nested[j].ID, j+1))
		}
		if len(nested) == 0 {
			eachPart(&controls[i], func(p *oscal.Part, role partRole, n int) {
				switch role {
				case roleRequirement:
					p.Props = withProperty(p.Props, propRequirementNumber, strconv.Itoa(n))
				case roleRecommendation:
					p.Props = withProperty(p.Props, propRecommendation, "true")
				case roleObjective:
				}
			})
		}
		pinRequirementIDs(nil, nested)
	}
	for i := range groups {
		pinRequirementIDs(list(groups[i].Groups), list(groups[i].Controls))
	}
}

// withProperty returns a list of properties with one of the importer set,
// unless it is there already: what a catalog records stays through the
// profiles that import each other.
func withProperty(props *[]oscal.Property, name, value string) *[]oscal.Property {
	if hasProperty(props, name) {
		return props
	}
	ret := append([]oscal.Property{}, list(props)...)
	ret = append(ret, oscal.Property{Ns: propNamespace, Name: name, Value: value})
	return &ret
}

// selector tells if a control is in a list of selections of an import.
type selector struct {
	// ids maps the ids listed to whether their children come with them.
	ids      map[string]bool
	patterns []selectorPattern
}

type selectorPattern struct {
	re       *regexp.Regexp
	children bool
}

func newSelector(selections []oscal.SelectControlById) (*selector, error) {
	s := &selector{ids: map[string]bool{}}
	for _, sel := range selections {
		children := sel.WithChildControls == selectChildren
		for _, id := range list(sel.WithIds) {
			s.ids[id] = s.ids[id] || children
		}
		for _, m := range list(sel.Matching) {
			if m.Pattern == "" {
				continue
			}
			re, err := globToRegexp(m.Pattern)
			if err != nil {
				return nil, fmt.Errorf("invalid pattern %q: %w", m.Pattern, err)
			}
			s.patterns = append(s.patterns, selectorPattern{re: re, children: children})
		}
	}
	return s, nil
}

// match reports if the control is selected and, when it is, if its
// children are with it.
func (s *selector) match(id string) (matched, children bool) {
	if c, ok := s.ids[id]; ok {
		matched, children = true, c
	}
	for _, p := range s.patterns {
		if p.re.MatchString(id) {
			matched = true
			children = children || p.children
		}
	}
	return matched, children
}

// globToRegexp compiles a pattern of an import, in which * stands for any
// run of characters and ? for any one.
func globToRegexp(pattern string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("^")
	for _, r := range pattern {
		switch r {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

// selection is what an import selects of what it imports.
type selection struct {
	all     bool
	include *selector
	exclude *selector
}

func newSelection(imp *oscal.Import) (*selection, error) {
	include, err := newSelector(list(imp.IncludeControls))
	if err != nil {
		return nil, err
	}
	exclude, err := newSelector(list(imp.ExcludeControls))
	if err != nil {
		return nil, err
	}
	return &selection{
		// An import that says nothing of what to include takes it all
		all:     imp.IncludeAll != nil || imp.IncludeControls == nil,
		include: include,
		exclude: exclude,
	}, nil
}

// catalog returns a catalog with the controls of another that are
// selected, in its groups.
func (s *selection) catalog(cat *oscal.Catalog) *oscal.Catalog {
	ret := &oscal.Catalog{}
	if groups := s.groups(list(cat.Groups)); len(groups) > 0 {
		ret.Groups = &groups
	}
	if controls := s.controls(list(cat.Controls), false, false); len(controls) > 0 {
		ret.Controls = &controls
	}
	return ret
}

// groups returns the groups that are left with controls, with those
// selected.
func (s *selection) groups(groups []oscal.Group) []oscal.Group {
	ret := []oscal.Group{}
	for i := range groups {
		g := groups[i]
		controls := s.controls(list(g.Controls), false, false)
		nested := s.groups(list(g.Groups))
		if len(controls) == 0 && len(nested) == 0 {
			continue
		}
		g.Controls, g.Groups = nil, nil
		if len(controls) > 0 {
			g.Controls = &controls
		}
		if len(nested) > 0 {
			g.Groups = &nested
		}
		ret = append(ret, g)
	}
	return ret
}

// controls returns the controls selected of a list. inherited is set when
// the parent of the controls was selected with its children, and excluded
// when it was excluded with them.
//
// A control that is selected keeps the controls nested in it that are
// selected too. One that is not gives way to them: they take its place in
// the list.
func (s *selection) controls(controls []oscal.Control, inherited, excluded bool) []oscal.Control {
	ret := []oscal.Control{}
	for i := range controls {
		c := controls[i]
		included, withChildren := s.include.match(c.ID)
		included = included || s.all || inherited
		withChildren = withChildren || s.all || inherited

		out, outChildren := s.exclude.match(c.ID)
		out = out || excluded
		outChildren = outChildren || excluded

		nested := s.controls(list(c.Controls), included && withChildren, out && outChildren)
		if !included || out {
			ret = append(ret, nested...)
			continue
		}
		c.Controls = nil
		if len(nested) > 0 {
			c.Controls = &nested
		}
		ret = append(ret, c)
	}
	return ret
}

// mergeCatalog adds the groups and the controls of a catalog to another.
// Groups of the same id become one, and a control that is already there is
// not added again.
func mergeCatalog(dst, src *oscal.Catalog) {
	seen := map[string]struct{}{}
	collectControlIDs(seen, list(dst.Groups), list(dst.Controls))

	groups := mergeGroups(seen, list(dst.Groups), list(src.Groups))
	dst.Groups = nil
	if len(groups) > 0 {
		dst.Groups = &groups
	}
	controls := mergeControls(seen, list(dst.Controls), list(src.Controls))
	dst.Controls = nil
	if len(controls) > 0 {
		dst.Controls = &controls
	}
}

// mergeBackMatter adds the resources of the back matter of a catalog to
// another, each one once: the links of the controls point at them.
func mergeBackMatter(dst, src *oscal.Catalog) {
	if src.BackMatter == nil || len(list(src.BackMatter.Resources)) == 0 {
		return
	}
	resources := []oscal.Resource{}
	if dst.BackMatter != nil {
		resources = append(resources, list(dst.BackMatter.Resources)...)
	}
	for _, resource := range list(src.BackMatter.Resources) {
		if !slices.ContainsFunc(resources, func(r oscal.Resource) bool { return r.UUID == resource.UUID }) {
			resources = append(resources, resource)
		}
	}
	dst.BackMatter = &oscal.BackMatter{Resources: &resources}
}

func collectControlIDs(seen map[string]struct{}, groups []oscal.Group, controls []oscal.Control) {
	for i := range controls {
		seen[controls[i].ID] = struct{}{}
		collectControlIDs(seen, nil, list(controls[i].Controls))
	}
	for i := range groups {
		collectControlIDs(seen, list(groups[i].Groups), list(groups[i].Controls))
	}
}

func mergeControls(seen map[string]struct{}, dst, src []oscal.Control) []oscal.Control {
	for i := range src {
		if _, ok := seen[src[i].ID]; ok {
			continue
		}
		collectControlIDs(seen, nil, src[i:i+1])
		dst = append(dst, src[i])
	}
	return dst
}

func mergeGroups(seen map[string]struct{}, dst, src []oscal.Group) []oscal.Group {
	for i := range src {
		g := src[i]
		at := -1
		for j := range dst {
			if dst[j].ID == g.ID {
				at = j
				break
			}
		}
		if at < 0 {
			// A new group, without the controls another import brought
			controls := mergeControls(seen, nil, list(g.Controls))
			nested := mergeGroups(seen, nil, list(g.Groups))
			if len(controls) == 0 && len(nested) == 0 {
				continue
			}
			g.Controls, g.Groups = nil, nil
			if len(controls) > 0 {
				g.Controls = &controls
			}
			if len(nested) > 0 {
				g.Groups = &nested
			}
			dst = append(dst, g)
			continue
		}

		controls := mergeControls(seen, list(dst[at].Controls), list(g.Controls))
		dst[at].Controls = nil
		if len(controls) > 0 {
			dst[at].Controls = &controls
		}
		nested := mergeGroups(seen, list(dst[at].Groups), list(g.Groups))
		dst[at].Groups = nil
		if len(nested) > 0 {
			dst[at].Groups = &nested
		}
	}
	return dst
}
