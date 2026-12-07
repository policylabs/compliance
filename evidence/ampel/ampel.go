// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

// Package ampel reads the evidence in AMPEL evaluation results: what each
// policy, group and block that is bound to framework controls says of
// them.
package ampel

import (
	"slices"
	"time"

	intoto "github.com/in-toto/attestation/go/v1"
	papi "github.com/policylabs/policy/api/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/policylabs/compliance"
)

type options struct {
	frameworks  []*papi.FrameworkRef
	attestation *compliance.Attestation
}

// Option changes how results are read.
type Option func(*options)

// WithAttestation records the attestation the results were read from in
// the evidence.
func WithAttestation(att *compliance.Attestation) Option {
	return func(o *options) {
		o.attestation = att
	}
}

// WithFrameworks gives the framework references of the policy set a policy
// or a group belongs to, to resolve the frameworks their controls name
// when the results do not carry them: those of a single policy or group
// that were not summarized.
func WithFrameworks(frameworks ...*papi.FrameworkRef) Option {
	return func(o *options) {
		o.frameworks = frameworks
	}
}

// FromResults returns the evidence in evaluation results of any kind: the
// results of a policy set, of a policy or of a group.
func FromResults(results papi.Results, opts ...Option) []*compliance.Evidence {
	switch r := results.(type) {
	case *papi.ResultSet:
		return FromResultSet(r, opts...)
	case *papi.Result:
		return FromResult(r, opts...)
	case *papi.ResultGroup:
		return FromResultGroup(r, opts...)
	}
	return nil
}

// FromResultSet returns the evidence in the results of a policy set: one
// for each control each of its policies, groups and blocks is bound to,
// with the status of that policy, group or block.
//
// The frameworks the controls name are resolved with the compliance
// summary of the set and with its framework references.
func FromResultSet(set *papi.ResultSet, opts ...Option) []*compliance.Evidence {
	if set == nil {
		return nil
	}
	summary := set.GetCompliance()
	if summary == nil {
		summary = summarize(&papi.ResultSet{
			Meta:    set.GetMeta(),
			Results: set.GetResults(),
			Groups:  set.GetGroups(),
		})
	}

	r := newReader(summary, set.GetMeta().GetFrameworks(), opts)
	for _, result := range set.GetResults() {
		r.result(result, "")
	}
	for _, group := range set.GetGroups() {
		r.group(group)
	}
	return r.evidence
}

// FromResult returns the evidence in the results of a policy: one for each
// control it is bound to.
func FromResult(result *papi.Result, opts ...Option) []*compliance.Evidence {
	if result == nil {
		return nil
	}
	summary := result.GetCompliance()
	if summary == nil {
		summary = summarize(&papi.ResultSet{
			Meta:    &papi.PolicySetMeta{Frameworks: buildOptions(opts).frameworks},
			Results: []*papi.Result{result},
		})
	}
	r := newReader(summary, buildOptions(opts).frameworks, opts)
	r.result(result, "")
	return r.evidence
}

// FromResultGroup returns the evidence in the results of a policy group:
// one for each control the group, its blocks and their policies are bound
// to.
func FromResultGroup(group *papi.ResultGroup, opts ...Option) []*compliance.Evidence {
	if group == nil {
		return nil
	}
	summary := group.GetCompliance()
	if summary == nil {
		summary = summarize(&papi.ResultSet{
			Meta:   &papi.PolicySetMeta{Frameworks: buildOptions(opts).frameworks},
			Groups: []*papi.ResultGroup{group},
		})
	}
	r := newReader(summary, buildOptions(opts).frameworks, opts)
	r.group(group)
	return r.evidence
}

func buildOptions(opts []Option) *options {
	o := &options{}
	for _, opt := range opts {
		opt(o)
	}
	return o
}

// summarize computes the compliance summary of results that carry none,
// without changing them.
func summarize(set *papi.ResultSet) []*papi.FrameworkSummary {
	set.SummarizeCompliance()
	return set.GetCompliance()
}

// reader collects the evidence of a tree of results.
type reader struct {
	// frameworks are the frameworks of the results, by the id their
	// controls name them with.
	frameworks  map[string]compliance.FrameworkRef
	attestation *compliance.Attestation
	evidence    []*compliance.Evidence
}

// newReader returns a reader that resolves the frameworks controls name
// with a compliance summary and with framework references.
//
// The summary comes first: it groups under one framework the controls of
// the ids that name it, and its reference carries the definition that
// tells which one it is. A summary keeps one id for each control though,
// so an id only used beside another on the same control is not in it. The
// references say those: one with a definition names it, and one without
// names only itself.
func newReader(summary []*papi.FrameworkSummary, refs []*papi.FrameworkRef, opts []Option) *reader {
	r := &reader{
		frameworks:  map[string]compliance.FrameworkRef{},
		attestation: buildOptions(opts).attestation,
	}
	for _, fw := range summary {
		for _, ctl := range fw.GetControls() {
			r.learn(ctl.GetControl().GetFramework(), fw.GetFramework())
		}
	}
	for _, ref := range refs {
		if ref.GetDefinition().GetUri() != "" {
			r.learn(ref.GetId(), ref)
		}
	}
	for _, ref := range refs {
		r.learn(ref.GetId(), ref)
	}
	return r
}

// learn records the framework an id names, unless it is known already.
func (r *reader) learn(id string, ref *papi.FrameworkRef) {
	if _, ok := r.frameworks[id]; ok {
		return
	}
	r.frameworks[id] = compliance.FrameworkRef{
		ID:   id,
		Name: ref.GetName(),
		URI:  ref.GetDefinition().GetUri(),
	}
}

// detail is what results say of an evaluation beyond how it ended.
type detail struct {
	description string
	group       string
	errors      []string
	parts       []*compliance.Part
}

// add records what something evaluated says of the controls it is bound
// to.
func (r *reader) add(
	controls []*papi.Control, status, source string, subject *intoto.ResourceDescriptor, date *timestamppb.Timestamp,
	d *detail,
) {
	for _, ctl := range controls {
		// A control with no id binds to nothing
		if ctl.GetId() == "" {
			continue
		}
		framework, ok := r.frameworks[ctl.GetFramework()]
		if !ok {
			framework = compliance.FrameworkRef{ID: ctl.GetFramework()}
		}
		r.evidence = append(r.evidence, &compliance.Evidence{
			Framework: framework,
			Control: compliance.ControlRef{
				Class: ctl.GetClass(),
				ID:    ctl.GetId(),
				Item:  ctl.GetItem(),
				Title: ctl.GetTitle(),
			},
			Status:      status,
			Source:      source,
			Subject:     toSubject(subject),
			Date:        toTime(date),
			Attestation: r.attestation,
			Description: d.description,
			Group:       d.group,
			Errors:      d.errors,
			Parts:       d.parts,
		})
	}
}

// result records the evidence of a policy, one of a group when it names
// it.
func (r *reader) result(result *papi.Result, group string) {
	r.add(
		result.GetMeta().GetControls(), result.GetStatus(), result.GetPolicy().GetId(),
		result.GetSubject(), result.GetDateEnd(),
		&detail{
			description: result.GetMeta().GetDescription(),
			group:       group,
			errors:      resultErrors(result),
		},
	)
}

func (r *reader) group(group *papi.ResultGroup) {
	id := group.GetGroup().GetId()
	d := &detail{}
	for _, block := range group.GetEvalResults() {
		d.parts = append(d.parts, parts(block.GetResults())...)
	}
	if msg := group.GetError(); msg != "" {
		d.errors = []string{msg}
	}
	r.add(
		group.GetMeta().GetControls(), group.GetStatus(), id,
		group.GetSubject(), group.GetDateEnd(), d,
	)
	for _, block := range group.GetEvalResults() {
		d := &detail{group: id, parts: parts(block.GetResults())}
		if msg := block.GetError().GetMessage(); msg != "" {
			d.errors = []string{msg}
		}
		// A block has no subject or date of its own
		r.add(
			block.GetMeta().GetControls(), block.GetStatus(), block.GetId(),
			group.GetSubject(), group.GetDateEnd(), d,
		)
		for _, result := range block.GetResults() {
			r.result(result, id)
		}
	}
}

// parts returns the policies something made of them was drawn from.
func parts(results []*papi.Result) []*compliance.Part {
	ret := make([]*compliance.Part, 0, len(results))
	for _, result := range results {
		ret = append(ret, &compliance.Part{
			Source:      result.GetPolicy().GetId(),
			Status:      result.GetStatus(),
			Description: result.GetMeta().GetDescription(),
			Errors:      resultErrors(result),
		})
	}
	return ret
}

// resultErrors returns the messages of the tenets of a policy that did not
// hold, each one once.
func resultErrors(result *papi.Result) []string {
	var ret []string
	for _, er := range result.GetEvalResults() {
		if msg := er.GetError().GetMessage(); msg != "" && !slices.Contains(ret, msg) {
			ret = append(ret, msg)
		}
	}
	return ret
}

func toSubject(subject *intoto.ResourceDescriptor) *compliance.Subject {
	if subject == nil {
		return nil
	}
	clone, ok := proto.Clone(subject).(*intoto.ResourceDescriptor)
	if !ok {
		return nil
	}
	return &compliance.Subject{
		Name:   clone.GetName(),
		URI:    clone.GetUri(),
		Digest: clone.GetDigest(),
	}
}

func toTime(date *timestamppb.Timestamp) time.Time {
	if date == nil {
		return time.Time{}
	}
	return date.AsTime()
}
