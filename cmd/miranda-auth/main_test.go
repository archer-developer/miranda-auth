package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestConfigFilePaths_MissingDirReturnsNilNoError(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "does-not-exist")

	paths, err := configFilePaths(dir, discardLogger())
	require.NoError(t, err)
	assert.Nil(t, paths)
}

func TestConfigFilePaths_SkipsNonYAMLFilesDistFileAndDirectories(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "config.yaml", "")
	writeFile(t, dir, "config.yaml.dist", "")
	writeFile(t, dir, "notes.txt", "")
	require.NoError(t, os.Mkdir(filepath.Join(dir, "backup.yaml"), 0o755))

	paths, err := configFilePaths(dir, discardLogger())
	require.NoError(t, err)
	assert.Equal(t, []string{filepath.Join(dir, "config.yaml")}, paths)
}

func TestConfigFilePaths_ReturnsFilesInSortedOrder(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "z.yaml", "")
	writeFile(t, dir, "a.yaml", "")
	writeFile(t, dir, "m.yaml", "")

	paths, err := configFilePaths(dir, discardLogger())
	require.NoError(t, err)
	assert.Equal(t, []string{
		filepath.Join(dir, "a.yaml"),
		filepath.Join(dir, "m.yaml"),
		filepath.Join(dir, "z.yaml"),
	}, paths)
}

func TestConfigFilePaths_UnreadableDirReturnsError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits don't apply on windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permission checks")
	}

	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o000))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) }) // let t.TempDir() clean up afterward

	_, err := configFilePaths(dir, discardLogger())
	assert.Error(t, err)
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644))
}
