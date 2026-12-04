package mcp

import (
	"strings"
	"testing"
	"unicode/utf8"

	sshpkg "github.com/michael-ltm/hopkit/internal/ssh"
	"github.com/stretchr/testify/require"
)

func TestTrimOutputKeepsHeadAndTailOnRuneBoundaries(t *testing.T) {
	s := strings.Repeat("头", 20000) + "END"
	got, cut := trimOutput(s, 3000)
	require.True(t, cut)
	require.True(t, utf8.ValidString(got))
	require.True(t, strings.HasPrefix(got, "头"))
	require.True(t, strings.HasSuffix(got, "END"))
	require.Contains(t, got, "bytes omitted")
	require.Less(t, len(got), 3300)

	same, cut := trimOutput("short", 3000)
	require.False(t, cut)
	require.Equal(t, "short", same)
}

func TestMaxOutputBytes(t *testing.T) {
	require.Equal(t, defaultMaxOutputBytes, maxOutputBytes(map[string]any{}))
	require.Equal(t, 1000, maxOutputBytes(map[string]any{"max_output_bytes": float64(1000)}))
	require.Equal(t, sshpkg.MaxCaptureBytes, maxOutputBytes(map[string]any{"max_output_bytes": float64(0)}))
	require.Equal(t, sshpkg.MaxCaptureBytes, maxOutputBytes(map[string]any{"max_output_bytes": float64(1 << 30)}))
}

func TestExecOutputReportsTrimAndLingering(t *testing.T) {
	out := map[string]any{}
	execOutput(out, &sshpkg.ExecResult{Stdout: strings.Repeat("x", 5000), Stderr: "TOKEN=secret-value", Lingering: true}, 1000)
	require.Equal(t, true, out["truncated"])
	require.Equal(t, "TOKEN=***", out["stderr"])
	require.Equal(t, lingeringNote, out["background_still_running"])

	plain := map[string]any{}
	execOutput(plain, &sshpkg.ExecResult{Stdout: "ok"}, 1000)
	require.Nil(t, plain["truncated"])
	require.Nil(t, plain["background_still_running"])
}
