// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package loader

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/policylabs/compliance"
	"github.com/policylabs/compliance/importers/gemara"
	"github.com/policylabs/compliance/importers/oscal"
)

const (
	gemaraFile = "../importers/gemara/testdata/catalog.gemara.yaml"
	gemaraDir  = "../importers/gemara/testdata/split"
	oscalFile  = "../importers/oscal/testdata/catalog.oscal.json"
	oscalDir   = "../importers/oscal/testdata"
	profile    = "profile.oscal.json"
)

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return data
}

// fileURL returns the file URL of an absolute path. A Windows path starts
// with its drive, which goes after the slash that starts the path of a URL.
func fileURL(host, abs string) string {
	path := filepath.ToSlash(abs)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return "file://" + host + path
}

func TestDrivePath(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		path    string
		windows bool
		expect  string
	}{
		{"/C:/dir/fw.yaml", true, "C:/dir/fw.yaml"},
		{"/d:/fw.yaml", true, "d:/fw.yaml"},
		{"/dir/fw.yaml", true, "/dir/fw.yaml"},
		{"/C:", true, "C:"},
		{"/C", true, "/C"},
		// Elsewhere it is a directory named as a drive is
		{"/C:/dir/fw.yaml", false, "/C:/dir/fw.yaml"},
	} {
		require.Equal(t, tc.expect, drivePath(tc.path, tc.windows), tc.path)
	}
}

func digest(data []byte) map[string]string {
	sum := sha256.Sum256(data)
	return map[string]string{"sha256": hex.EncodeToString(sum[:])}
}

// serve returns a server with the test documents.
func serve(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/fw.gemara.yaml", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(read(t, gemaraFile)) //nolint:errcheck // test server
	})
	// The format is told by the content, not by the name
	mux.HandleFunc("/framework", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(read(t, oscalFile)) //nolint:errcheck // test server
	})
	mux.HandleFunc("/page.html", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<html><body>Not a framework</body></html>")) //nolint:errcheck // test server
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

func TestLoadURL(t *testing.T) {
	t.Parallel()
	server := serve(t)

	t.Run("gemara", func(t *testing.T) {
		t.Parallel()
		location := server.URL + "/fw.gemara.yaml"
		fw, err := Load(t.Context(), location, WithLevels([]string{"maturity-1", "maturity-2"}))
		require.NoError(t, err)
		require.Equal(t, "test-framework", fw.ID)
		require.Equal(t, &compliance.Definition{
			URI: location, Format: gemara.Format, Digest: digest(read(t, gemaraFile)),
		}, fw.Definition)
		require.Equal(t, [][]string{{"maturity-1", "maturity-2"}}, fw.Levels)
	})

	t.Run("oscal", func(t *testing.T) {
		t.Parallel()
		location := server.URL + "/framework"
		fw, err := Load(t.Context(), location)
		require.NoError(t, err)
		require.Equal(t, "test-framework-oscal", fw.ID)
		require.Equal(t, &compliance.Definition{
			URI: location, Format: oscal.Format, Digest: digest(read(t, oscalFile)),
		}, fw.Definition)
	})

	// A mirror of a definition published elsewhere
	t.Run("stated-uri", func(t *testing.T) {
		t.Parallel()
		fw, err := Load(t.Context(), server.URL+"/framework", WithURI("https://example.com/canonical.json"))
		require.NoError(t, err)
		require.Equal(t, "https://example.com/canonical.json", fw.Definition.URI)
	})

	t.Run("not-found", func(t *testing.T) {
		t.Parallel()
		_, err := Load(t.Context(), server.URL+"/missing")
		require.ErrorContains(t, err, "404")
	})

	t.Run("not-a-framework", func(t *testing.T) {
		t.Parallel()
		_, err := Load(t.Context(), server.URL+"/page.html")
		require.ErrorIs(t, err, ErrUnknownFormat)
	})

	t.Run("too-large", func(t *testing.T) {
		t.Parallel()
		size := int64(len(read(t, oscalFile)))
		_, err := Load(t.Context(), server.URL+"/framework", WithMaxSize(size-1))
		require.ErrorIs(t, err, ErrTooLarge)

		_, err = Load(t.Context(), server.URL+"/framework", WithMaxSize(size))
		require.NoError(t, err, "a document of the size allowed is read")
	})

	t.Run("client", func(t *testing.T) {
		t.Parallel()
		client := &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
			return nil, http.ErrHandlerTimeout
		})}
		_, err := Load(t.Context(), server.URL+"/framework", WithHTTPClient(client))
		require.ErrorIs(t, err, http.ErrHandlerTimeout)
	})
}

type roundTripper func(*http.Request) (*http.Response, error)

func (rt roundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return rt(r)
}

func TestLoadPath(t *testing.T) {
	t.Parallel()
	abs, err := filepath.Abs(oscalFile)
	require.NoError(t, err)

	for _, tc := range []struct {
		name, location, id, format string
		hasDigest                  bool
	}{
		{"gemara-file", gemaraFile, "test-framework", gemara.Format, true},
		{"gemara-directory", gemaraDir, "test-framework", gemara.Format, false},
		{"oscal-file", oscalFile, "test-framework-oscal", oscal.Format, true},
		{"file-url", fileURL("", abs), "test-framework-oscal", oscal.Format, true},
		{"file-url-localhost", fileURL("localhost", abs), "test-framework-oscal", oscal.Format, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fw, err := Load(t.Context(), tc.location)
			require.NoError(t, err)
			require.Equal(t, tc.id, fw.ID)
			require.Equal(t, tc.format, fw.Definition.Format)
			require.Empty(t, fw.Definition.URI, "a path identifies nothing")
			require.Equal(t, tc.hasDigest, len(fw.Definition.Digest) > 0)
		})
	}

	// The URI of a local copy is stated
	fw, err := Load(t.Context(), gemaraDir, WithURI("https://example.com/fw/"))
	require.NoError(t, err)
	require.Equal(t, "https://example.com/fw/", fw.Definition.URI)
	// And the files of a directory are located under it
	require.Equal(t, []string{
		"https://example.com/fw/",
		"https://example.com/fw/TEST-AC.yaml",
		"https://example.com/fw/TEST-BR.yml",
		"https://example.com/fw/metadata.yaml",
	}, fw.Definition.URIs())
}

func TestLoadErrors(t *testing.T) {
	t.Parallel()
	_, err := Load(t.Context(), "testdata/missing.yaml")
	require.ErrorIs(t, err, os.ErrNotExist)

	_, err = Load(t.Context(), "git+https://github.com/example/frameworks@main#fw.yaml")
	require.ErrorIs(t, err, ErrUnsupportedLocation)

	_, err = Load(t.Context(), "file://elsewhere.example.com/fw.yaml")
	require.ErrorIs(t, err, ErrUnsupportedLocation)

	// A directory with nothing to read
	_, err = Load(t.Context(), t.TempDir())
	require.ErrorIs(t, err, ErrUnknownFormat)

	// A framework that is read but does not hold together is not one of
	// an unknown format
	_, err = Load(t.Context(), gemaraFile, WithLevels([]string{"maturity-9"}))
	require.ErrorIs(t, err, compliance.ErrInvalidFramework)
	require.NotErrorIs(t, err, ErrUnknownFormat)

	// OSCAL catalogs have no profiles to be levels
	_, err = Load(t.Context(), oscalFile, WithLevels([]string{"maturity-1"}))
	require.ErrorContains(t, err, "no profiles")
}

func TestParse(t *testing.T) {
	t.Parallel()
	fw, err := Parse(read(t, gemaraFile), WithURI("https://example.com/fw.yaml"))
	require.NoError(t, err)
	require.Equal(t, gemara.Format, fw.Definition.Format)
	require.Equal(t, "https://example.com/fw.yaml", fw.Definition.URI)

	fw, err = Parse(read(t, oscalFile))
	require.NoError(t, err)
	require.Equal(t, oscal.Format, fw.Definition.Format)

	_, err = Parse([]byte("just some text"))
	require.ErrorIs(t, err, ErrUnknownFormat)

	_, err = Parse(nil)
	require.ErrorIs(t, err, ErrUnknownFormat)

	// A profile names what it imports by where it is
	_, err = Parse(read(t, filepath.Join(oscalDir, profile)))
	require.ErrorIs(t, err, ErrProfileData)
}

// profileOf writes an OSCAL profile that imports all of an href.
func profileOf(href string) []byte {
	return fmt.Appendf(nil, `{"profile": {
  "uuid": "0b1f6a54-4d0e-4d52-9a57-6d5a6f6f2b22",
  "metadata": {"title": "A Profile", "version": "v1", "oscal-version": "1.1.3", "last-modified": "2026-01-15T10:00:00Z"},
  "imports": [{"href": %q, "include-all": {}}]
}}`, href)
}

func controlIDs(fw *compliance.Framework) []string {
	ids := make([]string, 0, len(fw.Controls))
	for _, c := range fw.Controls {
		ids = append(ids, c.ID)
	}
	return ids
}

// An OSCAL profile in a file imports from files, relative to it, and
// from URLs.
func TestLoadProfilePath(t *testing.T) {
	t.Parallel()
	path := filepath.Join(oscalDir, profile)
	fw, err := Load(t.Context(), path, WithURI("https://example.com/profile.json"))
	require.NoError(t, err)
	require.Equal(t, "test-profile-oscal", fw.ID)
	require.Equal(t, []string{"TEST-AC-01", "TEST-XX-01"}, controlIDs(fw))
	require.Len(t, fw.Control("TEST-AC-01").Items, 2)
	// The catalog it imports is a file, which identifies nothing
	require.Equal(t, &compliance.Definition{
		URI:    "https://example.com/profile.json",
		Format: oscal.Format,
		Digest: digest(read(t, path)),
		Imports: []*compliance.Definition{
			{Format: oscal.Format, Digest: digest(read(t, oscalFile))},
		},
	}, fw.Definition)

	abs, err := filepath.Abs(oscalFile)
	require.NoError(t, err)
	server := serve(t)
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "profiles", "sub dir"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "catalog.json"), read(t, oscalFile), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "profiles", "sub dir", "catalog.json"), read(t, oscalFile), 0o600))
	// A profile of a profile: its import is relative to where it is
	require.NoError(t, os.WriteFile(filepath.Join(dir, "profiles", "base.json"), profileOf("../catalog.json"), 0o600))

	for _, tc := range []struct{ name, href string }{
		{"relative", "../catalog.json"},
		{"escaped", "sub%20dir/catalog.json"},
		{"absolute", filepath.ToSlash(abs)},
		{"file-url", fileURL("", abs)},
		{"url", server.URL + "/framework"},
		{"profile", "base.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(dir, "profiles", tc.name+".profile.json")
			require.NoError(t, os.WriteFile(path, profileOf(tc.href), 0o600))
			fw, err := Load(t.Context(), path)
			require.NoError(t, err)
			require.Len(t, fw.Controls, 4)
			require.Empty(t, fw.Definition.URI)
		})
	}

	for _, tc := range []struct {
		name, href string
		expect     error
	}{
		{"missing", "nope.json", os.ErrNotExist},
		{"scheme", "git+https://example.com/catalog.json", ErrUnsupportedLocation},
		{"remote-file", "file://elsewhere.example.com/catalog.json", ErrUnsupportedLocation},
		{"not-found", server.URL + "/missing", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(dir, "profiles", tc.name+".profile.json")
			require.NoError(t, os.WriteFile(path, profileOf(tc.href), 0o600))
			_, err := Load(t.Context(), path)
			require.Error(t, err)
			if tc.expect != nil {
				require.ErrorIs(t, err, tc.expect)
			}
		})
	}

	// An OSCAL profile has no profiles to be levels either
	_, err = Load(t.Context(), path, WithLevels([]string{"maturity-1"}))
	require.ErrorContains(t, err, "no profiles")
}

// An OSCAL profile at a URL imports from URLs, relative to it, and never
// from the files of the machine.
func TestLoadProfileURL(t *testing.T) {
	t.Parallel()
	abs, err := filepath.Abs(oscalFile)
	require.NoError(t, err)

	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	document := func(path string, data []byte) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(data) //nolint:errcheck // test server
		})
	}
	document("/catalogs/catalog.json", read(t, oscalFile))
	document("/profiles/relative.json", profileOf("../catalogs/catalog.json"))
	document("/profiles/rooted.json", profileOf("/catalogs/catalog.json"))
	document("/profiles/absolute.json", profileOf(server.URL+"/catalogs/catalog.json"))
	document("/profiles/of-profile.json", profileOf("relative.json"))
	document("/profiles/file-url.json", profileOf(fileURL("", abs)))
	document("/profiles/of-file-url.json", profileOf("file-url.json"))
	document("/profiles/missing.json", profileOf("nope.json"))

	for _, name := range []string{"relative", "rooted", "absolute", "of-profile"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			location := server.URL + "/profiles/" + name + ".json"
			fw, err := Load(t.Context(), location)
			require.NoError(t, err)
			require.Len(t, fw.Controls, 4)
			require.Equal(t, location, fw.Definition.URI)
			// The framework is also the one of the catalog it imports,
			// by the URL it was fetched from
			require.Contains(t, fw.Definition.URIs(), server.URL+"/catalogs/catalog.json")
			require.Equal(t, location, fw.Definition.URIs()[0])
		})
	}
	fw, err := Load(t.Context(), server.URL+"/profiles/of-profile.json")
	require.NoError(t, err)
	require.Equal(t, []string{
		server.URL + "/profiles/of-profile.json",
		server.URL + "/profiles/relative.json",
		server.URL + "/catalogs/catalog.json",
	}, fw.Definition.URIs())

	for _, name := range []string{"file-url", "of-file-url"} {
		_, err := Load(t.Context(), server.URL+"/profiles/"+name+".json")
		require.ErrorIs(t, err, ErrUnsupportedLocation, name)
	}
	_, err = Load(t.Context(), server.URL+"/profiles/missing.json")
	require.ErrorContains(t, err, "404")

	// What a profile imports is held to the size allowed too
	_, err = Load(t.Context(), server.URL+"/profiles/relative.json", WithMaxSize(512))
	require.ErrorIs(t, err, ErrTooLarge)
}
