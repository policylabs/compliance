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
	"path/filepath"
	"runtime"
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

	// ErrProfileData is the error of parsing the data of an OSCAL profile,
	// which names the documents it imports by where they are.
	ErrProfileData = errors.New("an OSCAL profile cannot be read from its data alone")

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
// The format of the document is detected, see Parse. An OSCAL profile is
// read too: the documents it imports are fetched from where it says,
// which can be relative to where the profile is. A profile fetched from a
// URL can only import from URLs, never from the files of the machine.
//
// A framework is identified by where its definition is published. One
// loaded from a URL records it as the URI of its definition. A local path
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
		return parse(ctx, data, o, location)
	case "file":
		u, err := url.Parse(location)
		if err != nil {
			return nil, fmt.Errorf("%w: %q is not the URL of a local file", ErrUnsupportedLocation, location)
		}
		path, err := filePath(u)
		if err != nil {
			return nil, err
		}
		return loadPath(ctx, path, o)
	case "":
		return loadPath(ctx, location, o)
	default:
		return nil, fmt.Errorf("%w: scheme %q", ErrUnsupportedLocation, scheme)
	}
}

// Parse reads a framework definition from the data of a document,
// detecting its format: an OSCAL catalog, or a gemara control catalog.
//
// An OSCAL profile is not read from its data alone, as what it imports
// has to be fetched: Load reads one from its location.
func Parse(data []byte, opts ...Option) (*compliance.Framework, error) {
	if oscal.IsProfile(data) {
		return nil, fmt.Errorf("%w: load it from its location to fetch what it imports", ErrProfileData)
	}
	return parse(context.Background(), data, buildOptions(opts), "")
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

// parse reads a framework from the data of the document at a location,
// an http URL or the path of a file.
func parse(ctx context.Context, data []byte, o *options, location string) (*compliance.Framework, error) {
	isProfile := oscal.IsProfile(data)
	if oscal.IsCatalog(data) || isProfile {
		if len(o.levels) > 0 {
			return nil, errors.New("levels were declared, but an OSCAL catalog has no profiles to be levels")
		}
		if isProfile {
			return oscal.ParseProfile(data, importResolver(ctx, o, location), oscal.WithURI(o.uri))
		}
		return oscal.Parse(data, oscal.WithURI(o.uri))
	}

	fw, err := gemara.Parse(data, gemara.WithURI(o.uri), gemara.WithLevels(o.levels...))
	if errors.Is(err, gemara.ErrNotControlCatalog) {
		return nil, fmt.Errorf("%w: not an OSCAL catalog, and %w", ErrUnknownFormat, err)
	}
	return fw, err
}

// filePath returns the path a file URL names: one with no host, or with
// localhost as its host.
func filePath(u *url.URL) (string, error) {
	if (u.Host != "" && u.Host != "localhost") || u.Path == "" {
		return "", fmt.Errorf("%w: %q is not the URL of a local file", ErrUnsupportedLocation, u.String())
	}
	return drivePath(u.Path, runtime.GOOS == "windows"), nil
}

// drivePath returns the path of a file URL as the system writes it. On
// Windows the path of file:///C:/dir/file is C:/dir/file: the slash
// before the drive is of the URL, not of the path.
func drivePath(path string, windows bool) string {
	if windows && len(path) >= 3 && path[0] == '/' && path[2] == ':' {
		return path[1:]
	}
	return path
}

// loadPath reads a framework from a file, or from a directory holding the
// parts of a gemara catalog.
func loadPath(ctx context.Context, path string, o *options) (*compliance.Framework, error) {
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
	return parse(ctx, data, o, path)
}

// importResolver returns the resolver of the imports of an OSCAL profile
// that is at a location, an http URL or the path of a file. An href is
// relative to it.
//
// A profile at a URL imports from URLs only: a document that comes from
// the network does not get to name files of the machine. A profile in a
// file imports from files and from URLs.
func importResolver(ctx context.Context, o *options, location string) oscal.Resolver {
	return func(href string) (*oscal.Import, error) {
		target, remote, err := importLocation(location, href)
		if err != nil {
			return nil, err
		}
		var data []byte
		if remote {
			data, err = fetch(ctx, o, target)
		} else {
			data, err = os.ReadFile(target)
		}
		if err != nil {
			return nil, err
		}
		// A URL identifies the document. A path does not.
		ret := &oscal.Import{Data: data, Resolver: importResolver(ctx, o, target)}
		if remote {
			ret.URI = target
		}
		return ret, nil
	}
}

// importLocation returns where an href of the document at a location
// points to, and if it is a URL to fetch or the path of a file.
func importLocation(location, href string) (target string, remote bool, err error) {
	ref, err := url.Parse(href)
	if err != nil {
		return "", false, fmt.Errorf("%w: href %q: %w", ErrUnsupportedLocation, href, err)
	}
	scheme := strings.ToLower(ref.Scheme)

	// From a document at a URL
	if base, err := url.Parse(location); err == nil && isHTTP(base.Scheme) {
		resolved := base.ResolveReference(ref)
		if !isHTTP(resolved.Scheme) {
			return "", false, fmt.Errorf(
				"%w: a profile fetched from a URL cannot import %q", ErrUnsupportedLocation, href,
			)
		}
		return resolved.String(), true, nil
	}

	// From a document in a file
	var path string
	switch {
	case isHTTP(scheme):
		return href, true, nil
	case scheme == "file":
		if path, err = filePath(ref); err != nil {
			return "", false, err
		}
	case scheme == "":
		// The path of the reference, without the escapes of a URL
		path = ref.Path
	case len(scheme) == 1:
		// The drive of a Windows path
		path = href
	default:
		return "", false, fmt.Errorf("%w: scheme %q", ErrUnsupportedLocation, scheme)
	}
	if path == "" {
		return "", false, fmt.Errorf("%w: href %q names no document", ErrUnsupportedLocation, href)
	}
	path = filepath.FromSlash(path)
	if !filepath.IsAbs(path) {
		path = filepath.Join(filepath.Dir(location), path)
	}
	return path, false, nil
}

func isHTTP(scheme string) bool {
	return strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https")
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
