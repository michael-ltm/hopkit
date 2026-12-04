//go:build linux || darwin

package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	gssh "golang.org/x/crypto/ssh"
)

// startShellServer runs exec requests with the local /bin/sh the way sshd does:
// exit-status is sent when the command's own process exits, but the channel is
// closed only once stdout and stderr reach EOF, i.e. when every process that
// inherited them is gone.
func startShellServer(t *testing.T) *Client {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := gssh.NewSignerFromKey(key)
	require.NoError(t, err)
	serverConfig := &gssh.ServerConfig{NoClientAuth: true}
	serverConfig.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		_, channels, requests, err := gssh.NewServerConn(conn, serverConfig)
		if err != nil {
			return
		}
		go gssh.DiscardRequests(requests)
		for incoming := range channels {
			ch, reqs, err := incoming.Accept()
			if err != nil {
				return
			}
			go func() {
				for r := range reqs {
					if r.Type != "exec" {
						_ = r.Reply(false, nil)
						continue
					}
					var payload struct{ Command string }
					_ = gssh.Unmarshal(r.Payload, &payload)
					_ = r.Reply(true, nil)
					go runLikeSSHD(ch, payload.Command)
				}
			}()
		}
	}()
	clientConn, err := gssh.Dial("tcp", listener.Addr().String(), &gssh.ClientConfig{
		User: "fixture", HostKeyCallback: gssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = clientConn.Close() })
	return &Client{conn: clientConn}
}

func runLikeSSHD(ch gssh.Channel, command string) {
	outR, outW, _ := os.Pipe()
	errR, errW, _ := os.Pipe()
	cmd := exec.Command("/bin/sh", "-c", command)
	cmd.Stdout, cmd.Stderr = outW, errW
	if err := cmd.Start(); err != nil {
		_ = ch.Close()
		return
	}
	_ = outW.Close()
	_ = errW.Close()
	var copies sync.WaitGroup
	copies.Add(2)
	go func() { defer copies.Done(); _, _ = io.Copy(ch, outR) }()
	go func() { defer copies.Done(); _, _ = io.Copy(ch.Stderr(), errR) }()
	status := 0
	if err := cmd.Wait(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			status = ee.ExitCode()
		}
	}
	_, _ = ch.SendRequest("exit-status", false, gssh.Marshal(struct{ Status uint32 }{uint32(status)}))
	copies.Wait()
	_ = ch.Close()
}

func posixUserCommand(marker, command string) string {
	return loginUserCommand("/bin/sh", doneTrap(marker)+command)
}

func TestExecUntilDoneReturnsWhenBackgroundJobHoldsOutput(t *testing.T) {
	cli := startShellServer(t)
	dir := t.TempDir()
	flag := filepath.Join(dir, "still-running")
	// `&` backgrounds the whole && list, whose subshell keeps the session's
	// stdout while the job runs: a plain wait would last the full 30 s.
	command := "cd " + dir + " && sleep 30 > /dev/null 2>&1 < /dev/null & echo started; touch " + flag + "; exit 3"
	marker := newDoneMarker()
	start := time.Now()
	res, err := cli.ExecUntilDone(context.Background(), posixUserCommand(marker, command), marker)
	require.NoError(t, err)
	require.Less(t, time.Since(start), 10*time.Second)
	require.Equal(t, 3, res.ExitCode)
	require.True(t, res.Lingering)
	require.Contains(t, res.Stdout, "started")
	require.NotContains(t, res.Stderr, marker)
	require.FileExists(t, flag)
}

func TestExecUntilDoneWaitsNormallyWithoutBackgroundJobs(t *testing.T) {
	cli := startShellServer(t)
	marker := newDoneMarker()
	res, err := cli.ExecUntilDone(context.Background(), posixUserCommand(marker, "echo out; echo err >&2; exit 5"), marker)
	require.NoError(t, err)
	require.Equal(t, 5, res.ExitCode)
	require.False(t, res.Lingering)
	require.Equal(t, "out\n", res.Stdout)
	require.Equal(t, "err\n", res.Stderr)
}

func TestExecUntilDoneKeepsTimeout(t *testing.T) {
	cli := startShellServer(t)
	marker := newDoneMarker()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	res, err := cli.ExecUntilDone(ctx, posixUserCommand(marker, "echo partial; sleep 20"), marker)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Equal(t, -1, res.ExitCode)
	require.Equal(t, "partial\n", res.Stdout)
}

func TestDoneMarkerIsIgnoredWhenForged(t *testing.T) {
	cli := startShellServer(t)
	marker := newDoneMarker()
	// Output that looks like a marker but uses another nonce must not end the wait.
	other := newDoneMarker()
	res, err := cli.ExecUntilDone(context.Background(), posixUserCommand(marker, "printf '"+other+"0\\n' >&2; exit 2"), marker)
	require.NoError(t, err)
	require.Equal(t, 2, res.ExitCode)
	require.True(t, strings.Contains(res.Stderr, other))
}

func TestStripDoneMarker(t *testing.T) {
	m := "__HOPKIT_DONE_abc__"
	require.Equal(t, "a\nb\n", stripDoneMarker("a\nb\n\n"+m+"0\n", m))
	require.Equal(t, "", stripDoneMarker("\n"+m+"7\n", m))
	require.Equal(t, "keep\n", stripDoneMarker("keep\n", m))
}
