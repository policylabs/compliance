// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package gemara

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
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
// What is not a part of the catalog is left out: gemara artifacts of
// another type, a lexicon for example, and documents that are a list and
// not an artifact at all, as the Baseline's own list of terms is. A file
// that cannot be read is an error: it may be a part of the catalog.
//
// WithURI states where the directory is published. Each file read is then
// recorded with where it is: its name under that of the directory.
func ParseDir(path string, opts ...Option) (*compliance.Framework, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, fmt.Errorf("reading framework directory: %w", err)
	}

	parts := []part{}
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
			if isList(data) {
				continue
			}
			return nil, fmt.Errorf("%w: reading %s: %w", ErrNotControlCatalog, entry.Name(), err)
		}
		if artifact != gogemara.InvalidArtifact && artifact != gogemara.ControlCatalogArtifact {
			continue
		}
		parts = append(parts, part{name: entry.Name(), data: data})
	}
	if len(parts) == 0 {
		return nil, fmt.Errorf("%w: no YAML or JSON catalog files in %s", ErrNotControlCatalog, path)
	}
	return parseParts(parts, opts...)
}

// isList reports if a YAML or JSON document is a list. A gemara artifact
// is a mapping, so a list is not one, and no part of a catalog.
func isList(data []byte) bool {
	_, err := gogemara.Decode[[]any](data)
	return err == nil
}

// part is one of the documents a catalog is split over: its data and,
// when it was read from a file, the name of the file.
type part struct {
	name string
	data []byte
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
// The parts are the documents it was put together from, so each is
// recorded with its digest as an import of the definition, in the order
// given and before the documents the catalog extends. That is what tells
// which documents the framework was read from, and lets them be read
// again.
func ParseParts(parts [][]byte, opts ...Option) (*compliance.Framework, error) {
	unnamed := make([]part, 0, len(parts))
	for _, data := range parts {
		unnamed = append(unnamed, part{data: data})
	}
	return parseParts(unnamed, opts...)
}

func parseParts(parts []part, opts ...Option) (*compliance.Framework, error) {
	filled := make([]part, 0, len(parts))
	for _, p := range parts {
		if len(bytes.TrimSpace(p.data)) > 0 {
			filled = append(filled, p)
		}
	}
	switch len(filled) {
	case 0:
		return nil, fmt.Errorf("%w: the document is empty", ErrNotControlCatalog)
	case 1:
		return Parse(filled[0].data, opts...)
	}

	catalogs := make([]*gogemara.ControlCatalog, 0, len(filled))
	for i, p := range filled {
		catalog, err := gogemara.Decode[gogemara.ControlCatalog](p.data)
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
	fw, err := FromCatalog(merged, opts...)
	if err != nil {
		return nil, err
	}
	fw.Definition.Imports = append(partDefinitions(filled, fw.Definition.URI), fw.Definition.Imports...)
	return fw, nil
}

// partDefinitions returns the parts of a catalog as the documents its
// definition imports, each one once. A part read from a file is located
// under where the catalog is published, when that is known.
func partDefinitions(parts []part, uri string) []*compliance.Definition {
	ret := make([]*compliance.Definition, 0, len(parts))
	for _, p := range parts {
		sum := sha256.Sum256(p.data)
		def := &compliance.Definition{
			URI:    partURI(uri, p.name),
			Digest: map[string]string{"sha256": hex.EncodeToString(sum[:])},
			Format: Format,
		}
		known := slices.ContainsFunc(ret, func(have *compliance.Definition) bool {
			return have.URI == def.URI && have.Digest["sha256"] == def.Digest["sha256"]
		})
		if !known {
			ret = append(ret, def)
		}
	}
	return ret
}

// partURI returns where the file of a part is, given where the directory
// of the catalog is published. It is empty when either is not known, or
// when the location of the directory is not one a path can be added to.
func partURI(dir, name string) string {
	if dir == "" || name == "" {
		return ""
	}
	u, err := url.Parse(dir)
	if err != nil || u.Scheme == "" || u.Opaque != "" {
		return ""
	}
	return u.JoinPath(name).String()
}
