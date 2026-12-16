// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package gemara

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	gogemara "github.com/gemaraproj/go-gemara"

	"github.com/policylabs/compliance"
)

// ParseDir reads the framework a directory defines: a gemara control
// catalog split over several files, as the OSPS Baseline is published (one
// file with the metadata, one for each group with its controls).
//
// The YAML and JSON files of the directory are read in the order of their
// names and put together as ParseParts does. Subdirectories are not read.
// Gemara artifacts of another type, a lexicon for example, are left out.
func ParseDir(path string, opts ...Option) (*compliance.Framework, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, fmt.Errorf("reading framework directory: %w", err)
	}

	parts := [][]byte{}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		switch strings.ToLower(filepath.Ext(entry.Name())) {
		case ".yaml", ".yml", ".json":
		default:
			continue
		}
		data, err := os.ReadFile(filepath.Join(path, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("reading framework file: %w", err)
		}
		// Parts of a catalog have its type or, when they carry no
		// metadata, none.
		artifact, err := gogemara.DetectType(data)
		if err != nil {
			return nil, fmt.Errorf("%w: reading %s: %w", ErrNotControlCatalog, entry.Name(), err)
		}
		if artifact != gogemara.InvalidArtifact && artifact != gogemara.ControlCatalogArtifact {
			continue
		}
		parts = append(parts, data)
	}
	if len(parts) == 0 {
		return nil, fmt.Errorf("%w: no YAML or JSON catalog files in %s", ErrNotControlCatalog, path)
	}
	return ParseParts(parts, opts...)
}

// ParseParts reads the framework defined by a gemara control catalog that
// is split in parts, each one YAML or JSON.
//
// One part carries the metadata of the catalog and gives it its identity,
// wherever it comes in the list. The groups, the controls and what the
// parts extend are put together in the order given. Empty parts are skipped. More than one
// part may carry metadata when they name the same catalog: a part of
// another catalog is an error.
//
// A single part is read as Parse does. A framework read from several has
// no digest in its definition: there is no one document to take it of.
func ParseParts(parts [][]byte, opts ...Option) (*compliance.Framework, error) {
	filled := make([][]byte, 0, len(parts))
	for _, part := range parts {
		if len(bytes.TrimSpace(part)) > 0 {
			filled = append(filled, part)
		}
	}
	switch len(filled) {
	case 0:
		return nil, fmt.Errorf("%w: the document is empty", ErrNotControlCatalog)
	case 1:
		return Parse(filled[0], opts...)
	}

	catalogs := make([]*gogemara.ControlCatalog, 0, len(filled))
	for i, part := range filled {
		catalog, err := gogemara.Decode[gogemara.ControlCatalog](part)
		if err != nil {
			return nil, fmt.Errorf("%w: reading part %d: %w", ErrNotControlCatalog, i+1, err)
		}
		catalogs = append(catalogs, catalog)
	}

	// The part with the metadata leads
	lead := slices.IndexFunc(catalogs, func(c *gogemara.ControlCatalog) bool {
		return c.Metadata.Id != ""
	})
	if lead < 0 {
		return nil, fmt.Errorf("%w: no part carries the metadata of the catalog", ErrNotControlCatalog)
	}

	merged := &gogemara.ControlCatalog{
		Title:    catalogs[lead].Title,
		Metadata: catalogs[lead].Metadata,
	}
	for i, catalog := range catalogs {
		if id := catalog.Metadata.Id; id != "" && id != merged.Metadata.Id {
			return nil, fmt.Errorf(
				"%w: part %d is of catalog %q, not of %q",
				ErrNotControlCatalog, i+1, id, merged.Metadata.Id,
			)
		}
		merged.Groups = append(merged.Groups, catalog.Groups...)
		merged.Controls = append(merged.Controls, catalog.Controls...)
		merged.Extends = append(merged.Extends, catalog.Extends...)
	}
	return FromCatalog(merged, opts...)
}
