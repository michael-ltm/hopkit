package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	gssh "golang.org/x/crypto/ssh"
)

// MaxCaptureBytes caps how much stdout/stderr Exec retains per stream. Output
// beyond this is dropped (and Truncated is set) to avoid blowing up the
// caller's context window or memory on a chatty command.
const MaxCaptureBytes = 256 * 1024

// cappedBuffer is an io.Writer that retains up to cap bytes and discards the
// rest, recording whether any truncation occurred.
type cappedBuffer struct {
	cap       int
	buf       []byte
	truncated bool
}

func newCappedBuffer(cap int) *cappedBuffer {
	return &cappedBuffer{cap: cap}
}

// Write always reports len(p) consumed (so the SSH session keeps draining)
// but only stores bytes up to the cap.
func (b *cappedBuffer) Write(p []byte) (int, error) {
	if room := b.cap - len(b.buf); room > 0 {
		if len(p) > room {
			b.buf = append(b.buf, p[:room]...)
			b.truncated = true
		} else {
			b.buf = append(b.buf, p...)
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string  { return string(b.buf) }
func (b *cappedBuffer) Truncated() bool { return b.truncated }

// ExecResult is the captured output of one command.
type ExecResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
	// Truncated is true when stdout or stderr exceeded MaxCaptureBytes and the
	// excess was dropped.
	Truncated bool
	// Lingering is true when the command itself finished but a process it left
	// in the background still held stdout/stderr open, so Exec returned at the
	// command's end instead of waiting for those streams to close.
	Lingering bool
}

// Exec runs cmd on the remote and returns captured output. If ctx is
// canceled before the command completes, the session is closed and ctx.Err()
// is returned. Captured stdout/stderr are each capped at MaxCaptureBytes; if
// either stream overflows, ExecResult.Truncated is set.
func (c *Client) Exec(ctx context.Context, cmd string) (*ExecResult, error) {
	if c.conn == nil {
		return nil, errors.New("ssh client not connected")
	}
	sess, err := c.conn.NewSession()
	if err != nil {
		return nil, fmt.Errorf("new session: %w", err)
	}
	defer sess.Close()

	stdout := newCappedBuffer(MaxCaptureBytes)
	stderr := newCappedBuffer(MaxCaptureBytes)
	sess.Stdout = stdout
	sess.Stderr = stderr

	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()

	select {
	case <-ctx.Done():
		_ = sess.Signal(gssh.SIGKILL)
		_ = sess.Close() // accelerate teardown so sess.Run unblocks
		<-done           // drain goroutine before touching buffers
		return &ExecResult{Stdout: stdout.String(), Stderr: stderr.String(), ExitCode: -1,
			Truncated: stdout.Truncated() || stderr.Truncated()}, ctx.Err()
	case err := <-done:
		exit := 0
		if err != nil {
			var ee *gssh.ExitError
			if errors.As(err, &ee) {
				exit = ee.ExitStatus()
			} else {
				return &ExecResult{Stdout: stdout.String(), Stderr: stderr.String(), ExitCode: -1,
					Truncated: stdout.Truncated() || stderr.Truncated()}, err
			}
		}
		return &ExecResult{Stdout: stdout.String(), Stderr: stderr.String(), ExitCode: exit,
			Truncated: stdout.Truncated() || stderr.Truncated()}, nil
	}
}

// StreamExec runs cmd and writes stdout/stderr to the provided writers as
// they arrive. Useful for `hopkit exec` to show real-time output. This path is
// intentionally unbounded so the CLI can stream large output.
func (c *Client) StreamExec(ctx context.Context, cmd string, stdout, stderr io.Writer) (int, error) {
	if c.conn == nil {
		return -1, errors.New("ssh client not connected")
	}
	sess, err := c.conn.NewSession()
	if err != nil {
		return -1, fmt.Errorf("new session: %w", err)
	}
	defer sess.Close()
	sess.Stdout = stdout
	sess.Stderr = stderr

	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	select {
	case <-ctx.Done():
		_ = sess.Signal(gssh.SIGKILL)
		_ = sess.Close() // accelerate teardown so sess.Run unblocks
		<-done           // drain goroutine before returning
		return -1, ctx.Err()
	case err := <-done:
		if err != nil {
			var ee *gssh.ExitError
			if errors.As(err, &ee) {
				return ee.ExitStatus(), nil
			}
			return -1, err
		}
		return 0, nil
	}
}

// lingerGrace is how long ExecUntilDone waits for stdout/stderr to close after
// the command reported its end, before returning without them.
var lingerGrace = 1500 * time.Millisecond

// doneWatcher passes stderr through to its buffer and watches for the end
// marker the wrapper shell prints from its EXIT trap: "<marker><status>\n".
type doneWatcher struct {
	inner  io.Writer
	marker []byte
	tail   []byte
	once   sync.Once
	seen   chan struct{}
	status int
}

func newDoneWatcher(inner io.Writer, marker string) *doneWatcher {
	return &doneWatcher{inner: inner, marker: []byte(marker), seen: make(chan struct{})}
}

func (w *doneWatcher) Write(p []byte) (int, error) {
	n, err := w.inner.Write(p)
	// Keep only enough tail to find a marker split across writes.
	w.tail = append(w.tail, p...)
	if i := bytes.Index(w.tail, w.marker); i >= 0 {
		rest := w.tail[i+len(w.marker):]
		if j := bytes.IndexByte(rest, '\n'); j >= 0 {
			if code, convErr := strconv.Atoi(string(rest[:j])); convErr == nil {
				w.once.Do(func() { w.status = code; close(w.seen) })
			}
		}
	}
	if keep := len(w.marker) + 16; len(w.tail) > keep {
		w.tail = append(w.tail[:0], w.tail[len(w.tail)-keep:]...)
	}
	return n, err
}

// stripDoneMarker removes the wrapper's end-marker line from captured stderr.
func stripDoneMarker(stderr, marker string) string {
	i := strings.Index(stderr, marker)
	if i < 0 {
		return stderr
	}
	end := strings.IndexByte(stderr[i:], '\n')
	if end < 0 {
		end = len(stderr) - i
	} else {
		end++
	}
	start := i
	if start > 0 && stderr[start-1] == '\n' {
		start--
	}
	return stderr[:start] + stderr[i+end:]
}

// ExecUntilDone is Exec for a command whose shell prints marker plus its exit
// status to stderr when it ends. A plain Exec waits until every process holding
// the session's stdout/stderr has exited, so a command that leaves a background
// job attached to them (`a && b > log &`) would hang until the timeout. Here,
// once the marker arrives the streams get lingerGrace to close; if they do not,
// the session is closed and the result carries the marker's status with
// Lingering set. The background processes keep running.
func (c *Client) ExecUntilDone(ctx context.Context, cmd, marker string) (*ExecResult, error) {
	if c.conn == nil {
		return nil, errors.New("ssh client not connected")
	}
	sess, err := c.conn.NewSession()
	if err != nil {
		return nil, fmt.Errorf("new session: %w", err)
	}
	defer sess.Close()

	stdout := newCappedBuffer(MaxCaptureBytes)
	stderr := newCappedBuffer(MaxCaptureBytes)
	watcher := newDoneWatcher(stderr, marker)
	sess.Stdout = stdout
	sess.Stderr = watcher

	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()

	result := func(exit int, lingering bool) *ExecResult {
		return &ExecResult{Stdout: stdout.String(), Stderr: stripDoneMarker(stderr.String(), marker), ExitCode: exit,
			Truncated: stdout.Truncated() || stderr.Truncated(), Lingering: lingering}
	}
	finished := func(err error) (*ExecResult, error) {
		if err != nil {
			var ee *gssh.ExitError
			if errors.As(err, &ee) {
				return result(ee.ExitStatus(), false), nil
			}
			return result(-1, false), err
		}
		return result(0, false), nil
	}
	kill := func() {
		_ = sess.Signal(gssh.SIGKILL)
		_ = sess.Close()
		<-done
	}

	select {
	case <-ctx.Done():
		kill()
		return result(-1, false), ctx.Err()
	case err := <-done:
		return finished(err)
	case <-watcher.seen:
	}
	grace := time.NewTimer(lingerGrace)
	defer grace.Stop()
	select {
	case err := <-done:
		return finished(err)
	case <-ctx.Done():
		kill()
		return result(-1, false), ctx.Err()
	case <-grace.C:
		// Closing only our channel: processes holding the streams keep running
		// and get EPIPE if they write to them later.
		_ = sess.Close()
		<-done
		return result(watcher.status, true), nil
	}
}
