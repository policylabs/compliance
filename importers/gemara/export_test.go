// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package gemara

import (
	"testing"

	gogemara "github.com/gemaraproj/go-gemara"
	"github.com/stretchr/testify/require"

	"github.com/policylabs/compliance"
	"github.com/policylabs/compliance/importers/oscal"
)

// A framework read from a catalog and written back is read the same.
func TestToCatalogRoundTrip(t *testing.T) {
	t.Parallel()
	fw, err := ParseFile(testCatalog)
	require.NoError(t, err)

	catalog := ToCatalog(fw)
	require.Equal(t, gogemara.ControlCatalogArtifact, catalog.Metadata.Type)

	back, err := FromCatalog(catalog)
	require.NoError(t, err)

	// The source is of the document read, not of the framework
	back.Definition = fw.Definition
	require.Equal(t, fw, back)
}

// A framework read from an OSCAL catalog is kept as a gemara one, with
// the same controls and items.
func TestToCatalogFromOSCAL(t *testing.T) {
	t.Parallel()
	fw, err := oscal.ParseFile("../oscal/testdata/catalog.oscal.json")
	require.NoError(t, err)

	back, err := FromCatalog(ToCatalog(fw))
	require.NoError(t, err)
	require.Equal(t, fw.ID, back.ID)
	// The groups come back, without the ones they were nested in
	require.Len(t, back.Classes, len(fw.Classes))
	for i, group := range fw.Classes {
		flat := *group
		flat.Parent = ""
		require.Equal(t, &flat, back.Classes[i])
	}
	require.Len(t, back.Controls, len(fw.Controls))
	for i, control := range fw.Controls {
		require.Equal(t, control.ID, back.Controls[i].ID)
		require.Equal(t, control.Objective, back.Controls[i].Objective)
		require.Equal(t, control.Items, back.Controls[i].Items)
	}
}

func TestToCatalog(t *testing.T) {
	t.Parallel()
	require.Nil(t, ToCatalog(nil))

	catalog := ToCatalog(&compliance.Framework{
		ID: "test", Title: "Test Framework", Version: "v1", Description: "A framework",
		Profiles:   []*compliance.Profile{{ID: "one", Title: "Level One", Description: "The first"}},
		References: []*compliance.Reference{{ID: "REF", Title: "A reference", Version: "2", URL: "https://example.com/ref"}},
		Classes:    []*compliance.Class{{ID: "AC", Title: "Access Control", Description: "Who gets in"}},
		Levels:     [][]string{{"one"}},
		Controls: []*compliance.Control{
			{
				ID: "AC-01", Title: "Use MFA", Objective: "Keep accounts safe", Class: "AC",
				Guidance: "Not written",
				Links:    []*compliance.Link{{Rel: "reference", Href: "#REF"}},
				Mappings: []*compliance.Mapping{{Reference: "REF", Entries: []string{"1.1", "1.2"}, Remarks: "Close"}},
				Items: []*compliance.Item{
					{ID: "AC-01.01", Text: "MFA is required", Recommendation: "Turn it on", Profiles: []string{"one"}},
					{ID: "AC-01.02", Text: "Old", Retired: true, ReplacedBy: "AC-01.01"},
				},
			},
			{ID: "AC-02", Title: "Gone", Class: "AC", Retired: true, ReplacedBy: "AC-01"},
		},
	})

	require.Equal(t, &gogemara.ControlCatalog{
		Title: "Test Framework",
		Metadata: gogemara.Metadata{
			Id: "test", Type: gogemara.ControlCatalogArtifact, Version: "v1", Description: "A framework",
			ApplicabilityGroups: []gogemara.Group{{Id: "one", Title: "Level One", Description: "The first"}},
			MappingReferences: []gogemara.MappingReference{
				{Id: "REF", Title: "A reference", Version: "2", Url: "https://example.com/ref"},
			},
		},
		Groups: []gogemara.Group{{Id: "AC", Title: "Access Control", Description: "Who gets in"}},
		Controls: []gogemara.Control{
			{
				Id: "AC-01", Title: "Use MFA", Objective: "Keep accounts safe", Group: "AC",
				State: gogemara.LifecycleActive,
				Guidelines: []gogemara.MultiEntryMapping{{
					ReferenceId: "REF", Remarks: "Close",
					Entries: []gogemara.ArtifactMapping{{ReferenceId: "1.1"}, {ReferenceId: "1.2"}},
				}},
				AssessmentRequirements: []gogemara.AssessmentRequirement{
					{
						Id: "AC-01.01", Text: "MFA is required", Recommendation: "Turn it on",
						Applicability: []string{"one"}, State: gogemara.LifecycleActive,
					},
					{
						Id: "AC-01.02", Text: "Old", State: gogemara.LifecycleRetired,
						ReplacedBy: &gogemara.EntryMapping{EntryId: "AC-01.01"},
					},
				},
			},
			{
				Id: "AC-02", Title: "Gone", Group: "AC", State: gogemara.LifecycleRetired,
				ReplacedBy: &gogemara.EntryMapping{EntryId: "AC-01"},
			},
		},
	}, catalog)
}
