package mcp

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/michael-ltm/hopkit/internal/config"
	"github.com/michael-ltm/hopkit/internal/safety"
	sshpkg "github.com/michael-ltm/hopkit/internal/ssh"
)

// defaultExecTimeout is used when timeout_seconds is absent or invalid.
const defaultExecTimeout = 60 * time.Second

// detachLaunchTimeout bounds the background-launcher command (which returns
// immediately) so a wedged remote can't hang the tool.
const detachLaunchTimeout = 15 * time.Second

// execMultiConcurrency caps how many aliases exec_multi dials at once.
const execMultiConcurrency = 8

// defaultMaxOutputBytes caps each returned stream so one chatty command cannot
// flood the caller's context; the remote side still captures up to
// sshpkg.MaxCaptureBytes. max_output_bytes raises or lowers it per call.
const defaultMaxOutputBytes = 48 * 1024

// lingeringNote explains an exec that returned at its command's end while a
// process it started in the background still held the output streams.
const lingeringNote = "the command finished, but a process it started in the background still holds its stdout/stderr; " +
	"returned without waiting for it (it keeps running). Redirect background jobs (> file 2>&1 < /dev/null) or use detach:true."

// maxOutputBytes resolves max_output_bytes: absent = default, 0 = the full
// captured output.
func maxOutputBytes(args map[string]any) int {
	v, ok := args["max_output_bytes"].(float64)
	if !ok || v < 0 {
		return defaultMaxOutputBytes
	}
	if v == 0 || v > float64(sshpkg.MaxCaptureBytes) {
		return sshpkg.MaxCaptureBytes
	}
	return int(v)
}

// trimOutput keeps the first third and last two thirds of max bytes, cut on
// UTF-8 boundaries, and says how much was left out in between.
func trimOutput(s string, max int) (string, bool) {
	if max <= 0 || len(s) <= max {
		return s, false
	}
	head := max / 3
	for head > 0 && !utf8.RuneStart(s[head]) {
		head--
	}
	tail := len(s) - (max - head)
	for tail < len(s) && !utf8.RuneStart(s[tail]) {
		tail++
	}
	return s[:head] + fmt.Sprintf("\n[... %d bytes omitted; set max_output_bytes, or write the output to a file and read the part you need ...]\n", tail-head) + s[tail:], true
}

// execOutput masks secrets first (trimming must not split one and let its tail
// through) and then trims to the requested size.
func execOutput(out map[string]any, res *sshpkg.ExecResult, max int) {
	stdout, cutOut := trimOutput(safety.MaskSecrets(res.Stdout), max)
	stderr, cutErr := trimOutput(safety.MaskSecrets(res.Stderr), max)
	out["stdout"], out["stderr"] = stdout, stderr
	if res.Truncated || cutOut || cutErr {
		out["truncated"] = true
	}
	if res.Lingering {
		out["background_still_running"] = lingeringNote
	}
}

var (
	dialExecRemote       = sshpkg.Dial
	runExecRemoteCommand = func(ctx context.Context, cli *sshpkg.Client, command string) (*sshpkg.ExecResult, error) {
		return cli.ExecUser(ctx, command)
	}
)

// execTimeout resolves the command timeout from args. MCP numbers arrive as
// float64. Absent or invalid-negative defaults to 60s; 0 means NO timeout
// (returned as a 0 duration so the caller runs the command unbounded).
func execTimeout(args map[string]any) time.Duration {
	v, ok := args["timeout_seconds"].(float64)
	if !ok {
		return defaultExecTimeout
	}
	if v < 0 {
		return defaultExecTimeout
	}
	return time.Duration(v) * time.Second
}

func handleExec(ctx context.Context, deps Deps, args map[string]any) (any, error) {
	reason, err := requireReason(args)
	if err != nil {
		return errResult("bad_request", err.Error()), nil
	}
	alias := strArg(args, "alias")
	command := strArg(args, "command")
	if command == "" {
		return errResult("bad_request", "command is required"), nil
	}
	unsafe, _ := args["unsafe"].(bool)
	detach, _ := args["detach"].(bool)
	rawEnvironment, _ := args["raw_environment"].(bool)
	if detach && rawEnvironment {
		return errResult("bad_request", "raw_environment is not supported with detach"), nil
	}
	if !unsafe {
		if hit, why := safety.IsDangerous(command); hit {
			audit(deps, safety.Entry{Tool: "exec", Alias: alias, Reason: reason,
				Result: "blocked: dangerous command"})
			return errResult("dangerous",
				fmt.Sprintf("dangerous command blocked (%s); pass unsafe=true to override", why)), nil
		}
	}
	cfg, err := config.Load(deps.ConfigPath)
	if err != nil {
		return errResult("config", err.Error()), nil
	}
	s, ok := cfg.Servers[alias]
	if !ok {
		return errResult("not_found", fmt.Sprintf("unknown server %q", alias)), nil
	}
	cli, err := dialExecRemote(s, deps.sshOptions(ctx, sshpkg.BuildOpts{ConfigPath: deps.ConfigPath, Alias: alias, SkipDiscovery: rawEnvironment}))
	if err != nil {
		audit(deps, safety.Entry{Tool: "exec", Alias: alias, Reason: reason, Result: "ssh failed"})
		return errResult("ssh", safety.MaskSecrets(err.Error())), nil
	}
	defer cli.Close()

	if detach {
		return runDetached(ctx, deps, cli, alias, command, reason, unsafe, strArg(args, "platform"))
	}

	timeout := execTimeout(args)
	cmdCtx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		cmdCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	var res *sshpkg.ExecResult
	if rawEnvironment {
		res, err = cli.Exec(cmdCtx, command)
	} else {
		res, err = runExecRemoteCommand(cmdCtx, cli, command)
	}
	if err != nil {
		// Timeout / cancellation: ssh.Exec returns the partial output captured
		// so far plus ctx.Err(). Surface that partial output instead of dropping
		// it on the floor.
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			audit(deps, safety.Entry{Tool: "exec", Alias: alias, Reason: reason,
				Result: fmt.Sprintf("timed out after %s", timeout)})
			out := map[string]any{
				"alias": alias,
				"exit":  -1,
				"error": fmt.Sprintf("command timed out after %ds; raise timeout_seconds or use detach:true",
					int(timeout.Seconds())),
			}
			execOutput(out, res, maxOutputBytes(args))
			if errors.Is(err, context.DeadlineExceeded) {
				out["timed_out"] = true
			}
			return out, nil
		}
		// Genuine non-timeout exec error.
		audit(deps, safety.Entry{Tool: "exec", Alias: alias, Reason: reason, Result: "exec failed"})
		return errResult("exec", safety.MaskSecrets(err.Error())), nil
	}
	result := fmt.Sprintf("exit %d", res.ExitCode)
	if unsafe {
		result += " (unsafe=true — filter bypassed)"
	}
	if res.Lingering {
		result += " (background process still running)"
	}
	audit(deps, safety.Entry{Tool: "exec", Alias: alias, Reason: reason, Result: result})
	out := map[string]any{"alias": alias, "exit": res.ExitCode}
	execOutput(out, res, maxOutputBytes(args))
	return out, nil
}

// runDetached launches command in the background and returns immediately.
// Output is redirected to a log file the caller can poll with tail_logs.
// timeout_seconds is ignored for detached commands.
func runDetached(ctx context.Context, deps Deps, cli *sshpkg.Client, alias, command, reason string, unsafe bool, platform string) (any, error) {
	if strings.TrimSpace(platform) == "" || strings.EqualFold(platform, "auto") {
		platform = detectRemoteDetachPlatform(ctx, cli)
	}
	launcher := buildDetachLauncher(platform, command, time.Now().UnixNano())

	launchCtx, cancel := context.WithTimeout(ctx, detachLaunchTimeout)
	defer cancel()
	res, err := runExecRemoteCommand(launchCtx, cli, launcher.Command)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			audit(deps, safety.Entry{Tool: "exec", Alias: alias, Reason: reason, Result: "detach launcher timed out"})
			return errResult("exec", "detach launcher timed out before the command could be started"), nil
		}
		audit(deps, safety.Entry{Tool: "exec", Alias: alias, Reason: reason, Result: "detach launcher failed"})
		return errResult("exec", safety.MaskSecrets(err.Error())), nil
	}
	if res.ExitCode != 0 {
		audit(deps, safety.Entry{Tool: "exec", Alias: alias, Reason: reason,
			Result: fmt.Sprintf("detach launcher exit %d", res.ExitCode)})
		return errResult("exec", safety.MaskSecrets(fmt.Sprintf(
			"detach launcher exited %d: %s", res.ExitCode, res.Stderr))), nil
	}
	return finishDetachedLaunch(deps, alias, reason, unsafe, launcher, res.Stdout), nil
}

type detachLauncher struct {
	Platform string
	Command  string
	LogPath  string
}

func parseDetachMetadata(stdout string) (pid int, logPath string) {
	for _, rawLine := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(rawLine)
		switch {
		case strings.HasPrefix(line, "pid="):
			parsed, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "pid=")))
			if err == nil {
				pid = parsed
			}
		case strings.HasPrefix(line, "log="):
			logPath = strings.TrimSpace(strings.TrimPrefix(line, "log="))
		}
	}
	return pid, logPath
}

func buildDetachedResult(alias string, launcher detachLauncher, stdout string) map[string]any {
	logPath := launcher.LogPath
	pid := 0
	if launcher.Platform == "windows" {
		pid, logPath = parseDetachMetadata(stdout)
		metadataError := ""
		switch {
		case pid <= 0:
			metadataError = "Windows detach launcher did not return a confirmed process ID"
		case logPath == "":
			metadataError = "Windows detach launcher did not return readable log metadata"
		}
		if metadataError != "" {
			out := errResult("exec", metadataError)
			out["alias"] = alias
			out["detached"] = true
			out["platform"] = launcher.Platform
			out["stdout"] = safety.MaskSecrets(stdout)
			if pid > 0 {
				out["pid"] = pid
			}
			return out
		}
	}
	out := map[string]any{
		"alias":    alias,
		"detached": true,
		"platform": launcher.Platform,
		"log_path": logPath,
		"stdout":   safety.MaskSecrets(stdout),
		"note":     "running in background; poll with tail_logs on log_path",
	}
	if pid > 0 {
		out["pid"] = pid
	}
	return out
}

func finishDetachedLaunch(deps Deps, alias, reason string, unsafe bool, launcher detachLauncher, stdout string) map[string]any {
	out := buildDetachedResult(alias, launcher, stdout)
	result := "detached"
	if _, failed := out["error"]; failed {
		result = "detached (launch metadata unavailable)"
	}
	if unsafe {
		result += " (unsafe=true — filter bypassed)"
	}
	audit(deps, safety.Entry{Tool: "exec", Alias: alias, Reason: reason, Result: result})
	return out
}

func detectRemoteDetachPlatform(ctx context.Context, cli *sshpkg.Client) string {
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	res, err := runExecRemoteCommand(probeCtx, cli, "cmd /c ver")
	if err != nil {
		return "posix"
	}
	return detectDetachPlatform(res.Stdout, res.Stderr)
}

func detectDetachPlatform(stdout, stderr string) string {
	raw := strings.ToLower(stdout + "\n" + stderr)
	if strings.Contains(raw, "microsoft windows") || strings.Contains(raw, "windows [version") {
		return "windows"
	}
	return "posix"
}

func buildDetachLauncher(platform, command string, nonce int64) detachLauncher {
	if strings.EqualFold(platform, "windows") {
		logName := fmt.Sprintf("sshm-detach-%d.log", nonce)
		logPath := `$env:TEMP\` + logName
		logExpr := "(Join-Path $env:TEMP " + powershellSingleQuote(logName) + ")"
		normalizedCommand := strings.ReplaceAll(command, "\r\n", "\n")
		body := "& {\n" + normalizedCommand + "\n} *> " + logExpr
		childEncoded := base64.StdEncoding.EncodeToString(utf16LE(body))
		wrapper := fmt.Sprintf(
			"$ErrorActionPreference='Stop'; try { $log=%s; $childEncoded=%s; $p=Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand',$childEncoded) -WindowStyle Hidden -PassThru -ErrorAction Stop; if ($null -eq $p -or $p.Id -le 0) { throw 'child process did not return a valid PID' }; Write-Output ('pid=' + $p.Id); Write-Output ('log=' + $log) } catch { [Console]::Error.WriteLine('sshm detach launch failed: ' + $_.Exception.Message); exit 1 }",
			logExpr, powershellSingleQuote(childEncoded))
		return detachLauncher{Platform: "windows", Command: powershellEncodedCommand(wrapper), LogPath: logPath}
	}

	logPath := fmt.Sprintf("/tmp/sshm-detach-%d.log", nonce)
	inner := shellQuoteArg(command)
	wrapper := fmt.Sprintf(
		"if command -v setsid >/dev/null 2>&1; then nohup setsid sh -c %s </dev/null >%s 2>&1 & else nohup sh -c %s </dev/null >%s 2>&1 & fi",
		inner, shellQuoteArg(logPath), inner, shellQuoteArg(logPath))
	return detachLauncher{Platform: "posix", Command: wrapper, LogPath: logPath}
}

func powershellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// handleExecMulti runs the same command across several aliases concurrently
// (bounded) and aggregates per-alias results plus succeeded/failed summaries.
func handleExecMulti(ctx context.Context, deps Deps, args map[string]any) (any, error) {
	reason, err := requireReason(args)
	if err != nil {
		return errResult("bad_request", err.Error()), nil
	}
	command := strArg(args, "command")
	rawAliases, _ := args["aliases"].([]any)
	if command == "" || len(rawAliases) == 0 {
		return errResult("bad_request", "aliases (array) and command are required"), nil
	}

	var mu sync.Mutex
	results := map[string]any{}
	succeeded := []string{}
	failed := map[string]string{}

	var wg sync.WaitGroup
	sem := make(chan struct{}, execMultiConcurrency)

	for i, ra := range rawAliases {
		alias, ok := ra.(string)
		if !ok || strings.TrimSpace(alias) == "" {
			// Invalid entry: don't dispatch; record under a stable key.
			key := alias
			if key == "" {
				key = fmt.Sprintf("<invalid #%d>", i)
			}
			mu.Lock()
			failed[key] = "invalid alias entry (must be a non-empty string)"
			mu.Unlock()
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(alias string) {
			defer wg.Done()
			defer func() { <-sem }()
			single, _ := handleExec(ctx, deps, map[string]any{
				"alias": alias, "command": command, "reason": reason,
				"unsafe":           args["unsafe"],
				"timeout_seconds":  args["timeout_seconds"],
				"raw_environment":  args["raw_environment"],
				"max_output_bytes": args["max_output_bytes"],
			})
			ok, why := execOutcome(single)
			mu.Lock()
			results[alias] = single
			if ok {
				succeeded = append(succeeded, alias)
			} else {
				failed[alias] = why
			}
			mu.Unlock()
		}(alias)
	}
	wg.Wait()

	return map[string]any{
		"results":   results,
		"succeeded": succeeded,
		"failed":    failed,
	}, nil
}

// execOutcome inspects a single handleExec result map and reports whether it
// succeeded (exit==0) and, if not, a short reason for the failed summary.
func execOutcome(single any) (bool, string) {
	m, ok := single.(map[string]any)
	if !ok {
		return false, "unexpected result"
	}
	if e, ok := m["error"].(map[string]string); ok {
		return false, e["kind"] + ": " + e["message"]
	}
	if exit, ok := m["exit"].(int); ok {
		if exit == 0 {
			return true, ""
		}
		if to, _ := m["timed_out"].(bool); to {
			return false, "timed out"
		}
		return false, fmt.Sprintf("exit %d", exit)
	}
	return false, "no exit code"
}

// registerExecTools registers exec and exec_multi.
func registerExecTools(s *server.MCPServer, deps Deps, names []string) []string {
	execTool := mcp.NewTool("exec",
		mcp.WithDescription("Run in a noninteractive login shell with common POSIX install paths added (profile PATH wins; Windows refreshes user/system PATH; unknown shells unchanged). "+
			"On macOS an explicitly enabled desktop agent supplies existing GitHub credentials only to gh; file operations stay in SSH. A missing CLI or unavailable credential here does not mean the desktop user is logged out. Use check_environment to diagnose. Dangerous commands are blocked unless unsafe=true. "+
			"timeout_seconds bounds the run (0 = no timeout, default 60); on timeout the captured partial output is "+
			"returned with timed_out=true. The call returns when the command ends even if it left a background process "+
			"holding its output (background_still_running says so). Each stream is capped at max_output_bytes "+
			"(default 48 KiB, head and tail kept, truncated=true). Some MCP clients move calls running past about "+
			"120 s to the background, so for longer runs or waits use detach=true, which starts the command in the "+
			"background and returns a platform-specific log_path to poll with tail_logs (ignores timeout_seconds). "+
			"Requires reason; audited."),
		mcp.WithString("alias", mcp.Description("server alias")),
		mcp.WithString("command", mcp.Description("the shell command to run")),
		mcp.WithBoolean("raw_environment", mcp.Description("retain exact sshd environment without login profiles or PATH additions; foreground only")),
		mcp.WithString("reason", mcp.Description("why (required, audited)")),
		mcp.WithBoolean("unsafe", mcp.Description("bypass the dangerous-command filter")),
		mcp.WithNumber("timeout_seconds", mcp.Description("max seconds before the command is killed; 0 = no timeout; default 60")),
		mcp.WithNumber("max_output_bytes", mcp.Description("max bytes returned per stream (head and tail kept); default 49152; 0 = everything captured (up to 256 KiB)")),
		mcp.WithString("platform", mcp.Description("detach platform override: auto|posix|windows")),
		mcp.WithBoolean("detach", mcp.Description("run the command in the background and return immediately (poll output with tail_logs)")))
	s.AddTool(execTool, func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		out, err := handleExec(ctx, deps, req.GetArguments())
		if err != nil {
			return mcp.NewToolResultError(safety.MaskSecrets(err.Error())), nil
		}
		js, err := maskedJSONResult(out)
		if err != nil {
			return mcp.NewToolResultError(safety.MaskSecrets(err.Error())), nil
		}
		return mcp.NewToolResultText(js), nil
	})
	names = append(names, "exec")

	multiTool := mcp.NewTool("exec_multi",
		mcp.WithDescription("Run one command across several servers concurrently. Returns results (per-alias), "+
			"succeeded (aliases with exit 0) and failed (alias -> reason). Honors timeout_seconds per alias. "+
			"Requires reason; audited."),
		mcp.WithArray("aliases", mcp.Description("list of server aliases")),
		mcp.WithString("command", mcp.Description("the shell command to run")),
		mcp.WithBoolean("raw_environment", mcp.Description("retain exact sshd environment without login profiles or PATH additions; foreground only")),
		mcp.WithString("reason", mcp.Description("why (required, audited)")),
		mcp.WithBoolean("unsafe", mcp.Description("bypass the dangerous-command filter")),
		mcp.WithNumber("timeout_seconds", mcp.Description("max seconds per command before it is killed; 0 = no timeout; default 60")),
		mcp.WithNumber("max_output_bytes", mcp.Description("max bytes returned per stream and alias; default 49152; 0 = everything captured")))
	s.AddTool(multiTool, func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		out, err := handleExecMulti(ctx, deps, req.GetArguments())
		if err != nil {
			return mcp.NewToolResultError(safety.MaskSecrets(err.Error())), nil
		}
		js, err := maskedJSONResult(out)
		if err != nil {
			return mcp.NewToolResultError(safety.MaskSecrets(err.Error())), nil
		}
		return mcp.NewToolResultText(js), nil
	})
	names = append(names, "exec_multi")
	return names
}
