package mcp

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/michael-ltm/hopkit/internal/config"
	"github.com/pkg/sftp"
	"github.com/stretchr/testify/require"
)

// transferDeps writes a config containing a dummy alias and returns Deps. The
// alias is never actually dialed in these tests because every assertion
// targets a failure that happens before Dial.
func transferDeps(t *testing.T) (Deps, string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	cfg := config.New()
	cfg.Servers["h"] = &config.Server{Host: "1.2.3.4", User: "x", Auth: config.AuthKey}
	require.NoError(t, config.Save(cfgPath, cfg))
	return Deps{ConfigPath: cfgPath, AuditPath: filepath.Join(dir, "a.log"), AllowWrite: true}, dir
}

func errKind(t *testing.T, out any) string {
	t.Helper()
	m, ok := out.(map[string]any)
	require.True(t, ok, "result is not a map: %#v", out)
	e, ok := m["error"].(map[string]string)
	require.True(t, ok, "result has no error: %#v", out)
	return e["kind"]
}

func TestHandleUpload_MissingArgs(t *testing.T) {
	deps, dir := transferDeps(t)
	// A real local file so the missing-arg checks (which precede the file open)
	// are exercised in isolation.
	local := filepath.Join(dir, "src.txt")
	require.NoError(t, os.WriteFile(local, []byte("hi"), 0o600))

	cases := []struct {
		name string
		args map[string]any
	}{
		{"missing reason", map[string]any{"alias": "h", "local_path": local, "remote_path": "/tmp/x"}},
		{"missing alias", map[string]any{"local_path": local, "remote_path": "/tmp/x", "reason": "r"}},
		{"missing local_path", map[string]any{"alias": "h", "remote_path": "/tmp/x", "reason": "r"}},
		{"missing remote_path", map[string]any{"alias": "h", "local_path": local, "reason": "r"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := handleUpload(deps, tc.args)
			require.NoError(t, err)
			require.Equal(t, "bad_request", errKind(t, out))
		})
	}
}

func TestHandleUpload_NonexistentLocalFile(t *testing.T) {
	deps, dir := transferDeps(t)
	out, err := handleUpload(deps, map[string]any{
		"alias": "h", "local_path": filepath.Join(dir, "nope.txt"),
		"remote_path": "/tmp/x", "reason": "r",
	})
	require.NoError(t, err)
	require.Equal(t, "bad_request", errKind(t, out))
}

func TestHandleDownload_MissingArgs(t *testing.T) {
	deps, dir := transferDeps(t)
	local := filepath.Join(dir, "dst.txt")
	cases := []struct {
		name string
		args map[string]any
	}{
		{"missing reason", map[string]any{"alias": "h", "remote_path": "/tmp/x", "local_path": local}},
		{"missing alias", map[string]any{"remote_path": "/tmp/x", "local_path": local, "reason": "r"}},
		{"missing remote_path", map[string]any{"alias": "h", "local_path": local, "reason": "r"}},
		{"missing local_path", map[string]any{"alias": "h", "remote_path": "/tmp/x", "reason": "r"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := handleDownload(deps, tc.args)
			require.NoError(t, err)
			require.Equal(t, "bad_request", errKind(t, out))
		})
	}
}

func TestExpandLocalHome(t *testing.T) {
	home, err := os.UserHomeDir()
	require.NoError(t, err)

	got, err := expandLocalHome("~/foo/bar")
	require.NoError(t, err)
	require.Equal(t, filepath.Join(home, "foo/bar"), got)

	// No leading ~ is returned unchanged.
	got, err = expandLocalHome("/abs/path")
	require.NoError(t, err)
	require.Equal(t, "/abs/path", got)

	got, err = expandLocalHome("relative/path")
	require.NoError(t, err)
	require.Equal(t, "relative/path", got)
}

// pipeSFTP serves the local filesystem over an in-process SFTP connection.
func pipeSFTP(t *testing.T) *sftp.Client {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	srv, err := sftp.NewServer(serverConn)
	require.NoError(t, err)
	go func() { _ = srv.Serve() }()
	cli, err := sftp.NewClientPipe(clientConn, clientConn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cli.Close(); _ = srv.Close() })
	return cli
}

func TestUploadCreatesMissingRemoteDirectories(t *testing.T) {
	sc := pipeSFTP(t)
	local := filepath.Join(t.TempDir(), "chunk.bin")
	require.NoError(t, os.WriteFile(local, []byte("payload"), 0o600))
	remote := filepath.ToSlash(filepath.Join(t.TempDir(), "new", "nested", "chunk.bin"))

	res, err := uploadLocalFile(context.Background(), sc, local, remote, transferFileOptions{})
	require.NoError(t, err)
	require.EqualValues(t, 7, res.BytesCopied)
	got, err := os.ReadFile(filepath.FromSlash(remote))
	require.NoError(t, err)
	require.Equal(t, "payload", string(got))
}

func TestUploadNamesTheRemotePathOnFailure(t *testing.T) {
	sc := pipeSFTP(t)
	local := filepath.Join(t.TempDir(), "chunk.bin")
	require.NoError(t, os.WriteFile(local, []byte("x"), 0o600))
	// A regular file where a directory is needed cannot be created over.
	blocker := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	remote := filepath.ToSlash(filepath.Join(blocker, "sub", "chunk.bin"))

	_, err := uploadLocalFile(context.Background(), sc, local, remote, transferFileOptions{})
	require.Error(t, err)
	require.Contains(t, err.Error(), filepath.ToSlash(filepath.Join(blocker, "sub")))
}
