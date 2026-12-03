// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

// Package loader reads framework definitions from where they are
// published, in any of the formats the library reads.
package loader

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/policylabs/compliance"
	"github.com/policylabs/compliance/importers/gemara"
	"github.com/policylabs/compliance/importers/oscal"
)

// DefaultMaxSize is the size, in bytes, a framework document fetched from a
// URL can have unless WithMaxSize says otherwise.
const DefaultMaxSize = 32 << 20

// defaultTimeout bounds a fetch done with the default HTTP client.
const defaultTimeout = 30 * time.Second

var (
	// ErrUnsupportedLocation is the error of a location the loader does
	// not know how to read from.
	ErrUnsupportedLocation = errors.New("unsupported framework location")

	// ErrUnknownFormat is the error of a document in none of the formats
	// the library reads.
	ErrUnknownFormat = errors.New("unknown framework format")

	// ErrTooLarge is the error of a document over the size allowed.
	ErrTooLarge = errors.New("framework document is too large")
)

type options struct {
	levels  [][]string
	uri     string
	client  *http.Client
	maxSize int64
}

// Option changes how a framework is loaded.
type Option func(*options)

// WithLevels declares which profiles of the framework are levels: ordered
// sets of profile ids in which each one contains the requirements of the
// ones before it. Formats that have profiles cannot say it, so it is told
// beside the document.
func WithLevels(levels ...[]string) Option {
	return func(o *options) {
		o.levels = levels
	}
}

// WithURI states the location that identifies the framework, when it is
// not the one it is loaded from: a local copy of a published definition,
// for example.
func WithURI(uri string) Option {
	return func(o *options) {
		o.uri = uri
	}
}

// WithHTTPClient sets the client definitions are fetched with.
func WithHTTPClient(client *http.Client) Option {
	return func(o *options) {
		o.client = client
	}
}

// WithMaxSize sets the size, in bytes, a document fetched from a URL can
// have.
func WithMaxSize(size int64) Option {
	return func(o *options) {
		o.maxSize = size
	}
}

// Load reads a framework definition from a location: an http or https URL,
// or the path of a file or of a directory holding a gemara catalog split
// in parts (a file URL names a path too).
//
// The format of the document is detected, see Parse.
//
// A framework is identified by where its definition is published. One
// loaded from a URL records it as the URI of its source. A local path
// identifies nothing, so a framework loaded from one has no URI unless
// WithURI states it.
func Load(ctx context.Context, location string, opts ...Option) (*compliance.Framework, error) {
	o := buildOptions(opts)

	scheme := ""
	if u, err := url.Parse(location); err == nil && len(u.Scheme) > 1 {
		// A one letter scheme is the drive of a Windows path
		scheme = strings.ToLower(u.Scheme)
	}

	switch scheme {
	case "http", "https":
		if o.uri == "" {
			o.uri = location
		}
		data, err := fetch(ctx, o, location)
		if err != nil {
			return nil, err
		}
		return parse(data, o)
	case "file":
		u, err := url.Parse(location)
		if err != nil || (u.Host != "" && u.Host != "localhost") || u.Path == "" {
			return nil, fmt.Errorf("%w: %q is not the URL of a local file", ErrUnsupportedLocation, location)
		}
		return loadPath(u.Path, o)
	case "":
		return loadPath(location, o)
	default:
		return nil, fmt.Errorf("%w: scheme %q", ErrUnsupportedLocation, scheme)
	}
}

// Parse reads a framework definition from the data of a document,
// detecting its format: an OSCAL catalog, or a gemara control catalog.
func Parse(data []byte, opts ...Option) (*compliance.Framework, error) {
	return parse(data, buildOptions(opts))
}

func buildOptions(opts []Option) *options {
	o := &options{maxSize: DefaultMaxSize}
	for _, opt := range opts {
		opt(o)
	}
	if o.client == nil {
		o.client = &http.Client{Timeout: defaultTimeout}
	}
	return o
}

func parse(data []byte, o *options) (*compliance.Framework, error) {
	if oscal.IsCatalog(data) {
		if len(o.levels) > 0 {
			return nil, errors.New("levels were declared, but an OSCAL catalog has no profiles to be levels")
		}
		return oscal.Parse(data, oscal.WithURI(o.uri))
	}

	fw, err := gemara.Parse(data, gemara.WithURI(o.uri), gemara.WithLevels(o.levels...))
	if errors.Is(err, gemara.ErrNotControlCatalog) {
		return nil, fmt.Errorf("%w: not an OSCAL catalog, and %w", ErrUnknownFormat, err)
	}
	return fw, err
}

// loadPath reads a framework from a file, or from a directory holding the
// parts of a gemara catalog.
func loadPath(path string, o *options) (*compliance.Framework, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("reading framework: %w", err)
	}
	if info.IsDir() {
		fw, err := gemara.ParseDir(path, gemara.WithURI(o.uri), gemara.WithLevels(o.levels...))
		if errors.Is(err, gemara.ErrNotControlCatalog) {
			return nil, fmt.Errorf("%w: %w", ErrUnknownFormat, err)
		}
		return fw, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading framework: %w", err)
	}
	return parse(data, o)
}

// fetch reads the document at an http or https URL.
func fetch(ctx context.Context, o *options, location string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, location, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnsupportedLocation, err)
	}
	resp, err := o.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching framework: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // nothing to do about it

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching framework: %s answered %s", location, resp.Status)
	}

	// Read one byte over the limit to tell a document of that size from
	// a longer one.
	data, err := io.ReadAll(io.LimitReader(resp.Body, o.maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("fetching framework: %w", err)
	}
	if int64(len(data)) > o.maxSize {
		return nil, fmt.Errorf("%w: over %d bytes", ErrTooLarge, o.maxSize)
	}
	return data, nil
}
