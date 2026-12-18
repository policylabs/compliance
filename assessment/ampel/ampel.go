// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

// Package ampel reads the assessments in AMPEL evaluation results: what each
// policy, group and block that is bound to framework controls says of
// them.
//
// An assessment says what was evaluated, the policy, and on what: the
// attestations its tenets read, with who signed them, are its evidence. A
// policy that failed only because the attestations it reads were not there
// is marked inconclusive.
package ampel

import (
	"maps"
	"slices"

	intoto "github.com/in-toto/attestation/go/v1"
	papi "github.com/policylabs/policy/api/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/policylabs/compliance"
	v0 "github.com/policylabs/compliance/api/v0"
)

type options struct {
	frameworks  []*papi.FrameworkRef
	attestation *v0.Attestation
}

// Option changes how results are read.
type Option func(*options)

// WithAttestation records the attestation the results were read from in
// the assessments.
func WithAttestation(att *v0.Attestation) Option {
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

// FromResults returns the assessments in evaluation results of any kind: the
// results of a policy set, of a policy or of a group.
func FromResults(results papi.Results, opts ...Option) []*compliance.Assessment {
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

// FromResultSet returns the assessments in the results of a policy set: one
// for each control each of its policies, groups and blocks is bound to,
// with the status of that policy, group or block.
//
// The frameworks the controls name are resolved with the compliance
// summary of the set and with its framework references.
func FromResultSet(set *papi.ResultSet, opts ...Option) []*compliance.Assessment {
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
	return r.assessments
}

// FromResult returns the assessments in the results of a policy: one for each
// control it is bound to.
func FromResult(result *papi.Result, opts ...Option) []*compliance.Assessment {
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
	return r.assessments
}

// FromResultGroup returns the assessments in the results of a policy group:
// one for each control the group, its blocks and their policies are bound
// to.
func FromResultGroup(group *papi.ResultGroup, opts ...Option) []*compliance.Assessment {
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
	return r.assessments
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

// reader collects the assessments of a tree of results.
type reader struct {
	// frameworks are the frameworks of the results, by the id their
	// controls name them with.
	frameworks  map[string]compliance.FrameworkRef
	attestation *v0.Attestation
	assessments []*compliance.Assessment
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
	description  string
	group        string
	errors       []string
	guidance     []string
	parts        []*compliance.Part
	evidence     []*v0.Attestation
	inconclusive bool
}

// add records what something evaluated says of the controls it is bound
// to.
func (r *reader) add(
	controls []*papi.Control, status string, policy *intoto.ResourceDescriptor,
	subject *intoto.ResourceDescriptor, date *timestamppb.Timestamp, d *detail,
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
		r.assessments = append(r.assessments, &compliance.Assessment{
			Framework: framework,
			Control: compliance.ControlRef{
				Class: ctl.GetClass(),
				ID:    ctl.GetId(),
				Item:  ctl.GetItem(),
				Title: ctl.GetTitle(),
			},
			Assessment: &v0.Assessment{
				Status:       status,
				Policy:       policy,
				Evidence:     d.evidence,
				Source:       r.attestation,
				Time:         date,
				Inconclusive: d.inconclusive,
				Messages:     d.errors,
				Guidance:     d.guidance,
			},
			Subject:     toSubject(subject),
			Description: d.description,
			PolicyGroup: d.group,
			Parts:       d.parts,
		})
	}
}

// result records the assessments of a policy, one of a group when it names
// it.
func (r *reader) result(result *papi.Result, group string) {
	r.add(
		result.GetMeta().GetControls(), result.GetStatus(),
		policyOf(result.GetPolicy().GetId(), result.GetPolicy().GetLocation(), result.GetMeta().GetOrigin()),
		result.GetSubject(), result.GetDateEnd(),
		&detail{
			description:  result.GetMeta().GetDescription(),
			group:        group,
			errors:       resultErrors(result),
			guidance:     resultGuidance(result),
			evidence:     evidenceOf(result),
			inconclusive: inconclusive(result.GetStatus(), result),
		},
	)
}

func (r *reader) group(group *papi.ResultGroup) {
	id := group.GetGroup().GetId()
	d := &detail{}
	var all []*papi.Result
	for _, block := range group.GetEvalResults() {
		all = append(all, block.GetResults()...)
	}
	d.parts = parts(all)
	d.evidence = evidenceOf(all...)
	d.inconclusive = inconclusive(group.GetStatus(), all...)
	if msg := group.GetError().GetMessage(); msg != "" {
		d.errors = []string{msg}
	}
	d.guidance = groupGuidance(group)
	r.add(
		group.GetMeta().GetControls(), group.GetStatus(),
		policyOf(id, group.GetGroup().GetLocation(), group.GetMeta().GetOrigin()),
		group.GetSubject(), group.GetDateEnd(), d,
	)
	for _, block := range group.GetEvalResults() {
		d := &detail{
			group:        id,
			parts:        parts(block.GetResults()),
			evidence:     evidenceOf(block.GetResults()...),
			inconclusive: inconclusive(block.GetStatus(), block.GetResults()...),
		}
		if msg := block.GetError().GetMessage(); msg != "" {
			d.errors = []string{msg}
		}
		d.guidance = blockGuidance(block)
		// A block has no subject or date of its own, and nothing says
		// where it was read from: it is part of its group
		r.add(
			block.GetMeta().GetControls(), block.GetStatus(), policyOf(block.GetId(), nil, nil),
			group.GetSubject(), group.GetDateEnd(), d,
		)
		for _, result := range block.GetResults() {
			r.result(result, id)
		}
	}
}

// policyOf describes what was evaluated: its id in the results, where it
// was read from when they say, and its digest. The location is the one
// the policy was referenced at, and for lack of one that of its origin;
// the digest is that of the policy as the compiler read it.
func policyOf(id string, location, origin *intoto.ResourceDescriptor) *intoto.ResourceDescriptor {
	policy := &intoto.ResourceDescriptor{Name: id, Uri: location.GetUri()}
	if policy.GetUri() == "" {
		policy.Uri = origin.GetUri()
	}
	switch {
	case len(origin.GetDigest()) > 0:
		policy.Digest = maps.Clone(origin.GetDigest())
	case len(location.GetDigest()) > 0:
		policy.Digest = maps.Clone(location.GetDigest())
	}
	return policy
}

// evidenceOf returns the attestations the tenets of policies were
// evaluated on, each one once: its type, the attestation and who signed
// it, as the evaluation verified them.
func evidenceOf(results ...*papi.Result) []*v0.Attestation {
	var ret []*v0.Attestation
	for _, result := range results {
		for _, er := range result.GetEvalResults() {
			for _, ref := range er.GetStatements() {
				att := &v0.Attestation{PredicateType: ref.GetType()}
				if ref.GetAttestation() != nil {
					if clone, ok := proto.Clone(ref.GetAttestation()).(*intoto.ResourceDescriptor); ok {
						att.Attestation = clone
					}
				}
				for _, identity := range ref.GetIdentities() {
					if principal := identity.Principal(); principal != "" && !slices.Contains(att.Signers, principal) {
						att.Signers = append(att.Signers, principal)
					}
				}
				if !slices.ContainsFunc(ret, func(o *v0.Attestation) bool { return proto.Equal(o, att) }) {
					ret = append(ret, att)
				}
			}
		}
	}
	return ret
}

// inconclusive reports if something that did not pass failed only for
// lack of attestations: every tenet of its policies that did not hold was
// left without evaluating for missing them. The failure may be one of
// timing: the attestations had not landed.
func inconclusive(status string, results ...*papi.Result) bool {
	if status != papi.StatusFAIL && status != papi.StatusSOFTFAIL {
		return false
	}
	missing := false
	for _, result := range results {
		for _, er := range result.GetEvalResults() {
			switch {
			case er.MissingAttestations():
				missing = true
			case er.GetError().GetMessage() != "" || er.GetStatus() == papi.StatusFAIL || er.GetStatus() == papi.StatusSOFTFAIL:
				return false
			}
		}
	}
	return missing
}

// parts returns the policies something made of them was drawn from.
func parts(results []*papi.Result) []*compliance.Part {
	ret := make([]*compliance.Part, 0, len(results))
	for _, result := range results {
		ret = append(ret, &compliance.Part{
			Policy:      result.GetPolicy().GetId(),
			Status:      result.GetStatus(),
			Description: result.GetMeta().GetDescription(),
			Messages:    resultErrors(result),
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

// didNotPass reports if a status is one that guidance is given for.
func didNotPass(status string) bool {
	return status == papi.StatusFAIL || status == papi.StatusSOFTFAIL
}

// appendOnce adds the texts that are not empty and not there already.
func appendOnce(list []string, texts ...string) []string {
	for _, text := range texts {
		if text != "" && !slices.Contains(list, text) {
			list = append(list, text)
		}
	}
	return list
}

// resultGuidance returns what the tenets of a policy that did not pass say
// to do about what did not hold, each guidance once.
func resultGuidance(result *papi.Result) []string {
	if !didNotPass(result.GetStatus()) {
		return nil
	}
	ret := appendOnce(nil, result.GetError().GetGuidance())
	for _, er := range result.GetEvalResults() {
		ret = appendOnce(ret, er.GetError().GetGuidance())
	}
	return ret
}

// blockGuidance returns what to do about a block that did not pass. The
// guidance of the block itself is the one that counts: the evaluation
// wrote it knowing how its policies combine. For lack of one it is that of
// its policies that did not pass.
func blockGuidance(block *papi.BlockEvalResult) []string {
	if !didNotPass(block.GetStatus()) {
		return nil
	}
	if guidance := block.GetError().GetGuidance(); guidance != "" {
		return []string{guidance}
	}
	var ret []string
	for _, result := range block.GetResults() {
		ret = appendOnce(ret, resultGuidance(result)...)
	}
	return ret
}

// groupGuidance returns what to do about a group that did not pass: its
// own guidance, and for lack of one that of its blocks that did not pass.
func groupGuidance(group *papi.ResultGroup) []string {
	if !didNotPass(group.GetStatus()) {
		return nil
	}
	if guidance := group.GetError().GetGuidance(); guidance != "" {
		return []string{guidance}
	}
	var ret []string
	for _, block := range group.GetEvalResults() {
		ret = appendOnce(ret, blockGuidance(block)...)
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
