// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package compliance

import (
	"errors"
	"fmt"
	"slices"
)

// ErrUnknownProfile is the error of asking for a profile the framework
// does not define.
var ErrUnknownProfile = errors.New("unknown profile")

// Scope is the part of a framework that is asked for: the whole of it, or
// one of its profiles. It tells which items apply.
type Scope struct {
	// profile is the profile asked for, empty for the whole framework.
	profile string

	// profiles are the profiles an item can apply in to be in
	// scope: the one asked for and, when it is a level, the ones below.
	profiles []string
}

// Scope returns the scope of a profile of the framework. With no profile
// it is the whole framework: every item that is not retired.
//
// When the profile is a level its scope contains the levels below it in
// its set: asking for level N asks for N and everything below.
func (fw *Framework) Scope(profile string) (*Scope, error) {
	if profile == "" {
		return &Scope{}, nil
	}
	if fw.Profile(profile) == nil {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProfile, profile)
	}

	scope := &Scope{profile: profile, profiles: []string{profile}}
	for _, set := range fw.Levels {
		if i := slices.Index(set, profile); i >= 0 {
			scope.profiles = slices.Clone(set[:i+1])
			break
		}
	}
	return scope, nil
}

// Profile returns the profile the scope was asked for, empty when it is
// the whole framework.
func (s *Scope) Profile() string {
	return s.profile
}

// Profiles returns the profiles the scope is made of: the one asked for,
// preceded by the levels below it when it is a level. It is empty for the
// whole framework.
func (s *Scope) Profiles() []string {
	return slices.Clone(s.profiles)
}

// Applies reports if an item of a control is in scope. A retired
// item, or one of a retired control, never is. An item that
// lists no profiles applies in all of them.
func (s *Scope) Applies(control *Control, item *Item) bool {
	if control == nil || item == nil || control.Retired || item.Retired {
		return false
	}
	if s.profile == "" || len(item.Profiles) == 0 {
		return true
	}
	return slices.ContainsFunc(item.Profiles, func(id string) bool {
		return slices.Contains(s.profiles, id)
	})
}

// Items returns the items of a control that are in scope,
// in the order of the definition.
func (s *Scope) Items(control *Control) []*Item {
	if control == nil {
		return nil
	}
	ret := make([]*Item, 0, len(control.Items))
	for _, r := range control.Items {
		if s.Applies(control, r) {
			ret = append(ret, r)
		}
	}
	return ret
}
