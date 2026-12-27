package artifact

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// A pantry is a URL or, when ZPKG_RECIPES / ZPKG_RECIPES_OVERLAY holds an
// ABSOLUTE directory path, a directory on this machine. The one spelling for a
// local pantry is that bare absolute path (/pantry/projects); file:// is not
// accepted, so there is nothing to normalise and nothing to mis-parse.
//
// It exists for a build whose network is cut except for the registry: the
// pantry checkout is bind-mounted and read from disk, where the HTTP spelling
// died on `lookup raw.githubusercontent.com: connection refused`.

// maxLocalRecipeBytes bounds one local file read. HTTP bodies are not bounded
// at this layer; a local path can name a device or an endless file, so it is.
const maxLocalRecipeBytes = 16 << 20

// isLocalPantry reports whether base names a directory rather than a URL.
func isLocalPantry(base string) bool {
	return filepath.IsAbs(base)
}

// pantryGet reads <base>/<project>/<name> from a URL or a local directory.
// A local file that does not exist is reported exactly as a 404 is, so
// isNotFound and the overlay-to-base fallback behave identically; every other
// failure (permission, a directory where a file should be, too large) is an
// error and is never read as an absence.
func pantryGet(base, project, name string) ([]byte, error) {
	if !isLocalPantry(base) {
		return httpGet(fmt.Sprintf("%s/%s/%s", base, project, name))
	}
	return localPantryRead(base, project, name)
}

// shownPantry is a recipe source as a message may show it. A directory is shown
// as written, unless it holds a character that a URL gives a meaning to: it may
// be a URL whose scheme was left out.
func shownPantry(base string) string {
	if !isLocalPantry(base) {
		return redactURL(base)
	}
	if strings.ContainsAny(base, "@?#;") {
		return "(value not shown)"
	}
	return base
}

// openPantry opens dir; its error names the directory as shown.
func openPantry(dir, shown string) (*os.Root, error) {
	root, err := os.OpenRoot(dir)
	return root, namePath(err, shown)
}

// readPantry reads f up to one byte past the limit; its error names the file
// as shown, where f's own name holds the directory as configured.
func readPantry(f *os.File, shown string) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(f, maxLocalRecipeBytes+1))
	return b, namePath(err, shown)
}

// namePath returns err with the path it names replaced by shown.
func namePath(err error, shown string) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		pe.Path = shown
	}
	return err
}

func localPantryRead(dir, project, name string) ([]byte, error) {
	base := shownPantry(dir) // what a message may show
	rel := filepath.Join(filepath.FromSlash(project), name)
	url := "file://" + filepath.ToSlash(filepath.Join(base, rel))
	if project == "" || !filepath.IsLocal(rel) {
		return nil, fmt.Errorf("pantry path %q escapes %s", rel, base)
	}
	root, err := openPantry(dir, base)
	if err != nil {
		// A pantry directory that is not there is a misconfiguration, not a
		// project the pantry lacks: it must not fall back in silence.
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, &httpStatusError{url: url, status: http.StatusNotFound}
		}
		return nil, err
	}
	defer f.Close()
	b, err := readPantry(f, filepath.Join(base, rel))
	if err != nil {
		return nil, err
	}
	if len(b) > maxLocalRecipeBytes {
		return nil, fmt.Errorf("%s: larger than %d bytes", url, maxLocalRecipeBytes)
	}
	return b, nil
}
