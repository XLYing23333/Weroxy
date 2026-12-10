package menu

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"weroxy/client/internal/config"
)

type fakeTerminal struct {
	keys   []string
	closed bool
}

func (t *fakeTerminal) Key(context.Context) (string, error) {
	if len(t.keys) == 0 {
		return "", io.EOF
	}
	k := t.keys[0]
	t.keys = t.keys[1:]
	return k, nil
}
func (t *fakeTerminal) Size() (int, int) { return 30, 100 }
func (*fakeTerminal) Pause() error       { return nil }
func (*fakeTerminal) Resume() error      { return nil }
func (t *fakeTerminal) Close() error     { t.closed = true; return nil }

type fakeSystem struct {
	active, enabled string
	calls           []string
	fail            bool
}

func (s *fakeSystem) HasSudo(context.Context) bool            { return true }
func (s *fakeSystem) Active(context.Context) (string, error)  { return s.active, nil }
func (s *fakeSystem) Enabled(context.Context) (string, error) { return s.enabled, nil }
func (s *fakeSystem) record(v string) error {
	s.calls = append(s.calls, v)
	if s.fail {
		return errors.New("fixture failure")
	}
	return nil
}
func (s *fakeSystem) EnsureUser(context.Context) error                      { return s.record("user") }
func (s *fakeSystem) Install(context.Context, string, string, string) error { return s.record("sync") }
func (s *fakeSystem) DaemonReload(context.Context) error                    { return s.record("reload") }
func (s *fakeSystem) Enable(context.Context) error                          { return s.record("enable") }
func (s *fakeSystem) Disable(context.Context) error                         { return s.record("disable") }
func (s *fakeSystem) Start(context.Context) error                           { return s.record("start") }
func (s *fakeSystem) Stop(context.Context) error                            { return s.record("stop") }
func (s *fakeSystem) Restart(context.Context) error                         { return s.record("restart") }
func (s *fakeSystem) Installed(context.Context) bool                        { return true }
func (s *fakeSystem) Remove(context.Context) error                          { return s.record("remove") }
func (s *fakeSystem) Uninstall(_ context.Context, _ string, purge bool) error {
	if purge {
		return s.record("purge")
	}
	return s.record("uninstall")
}

const key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

func profile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "client.conf")
	if err := config.Save(p, "localhost", key, ""); err != nil {
		t.Fatal(err)
	}
	return p
}
func TestMenuProfileDefaultPortAndMaskedKey(t *testing.T) {
	p := filepath.Join(t.TempDir(), "client.conf")
	_ = config.EnsureUserProfile(p)
	term := &fakeTerminal{keys: []string{"enter", "localhost", "enter", "enter", key, "enter", "q"}}
	var out bytes.Buffer
	if Run(t.Context(), Option{ConfigPath: p, System: &fakeSystem{}, Terminal: term, Stdout: &out}) != 0 {
		t.Fatal("run")
	}
	cfg, err := config.Load(p)
	if err != nil || cfg.Server != "localhost:29999" || cfg.Key != key {
		t.Fatalf("saved: %v", err)
	}
	if strings.Contains(out.String(), key) || !strings.Contains(out.String(), "29999") || strings.Contains(out.String(), "YES") {
		t.Fatal("wrong form")
	}
	if !term.closed {
		t.Fatal("terminal not restored")
	}
}
func TestCancelKeepsExistingProfile(t *testing.T) {
	p := profile(t)
	before, _ := os.ReadFile(p)
	term := &fakeTerminal{keys: []string{"enter", "other-host", "enter", "esc", "q"}}
	Run(t.Context(), Option{ConfigPath: p, System: &fakeSystem{}, Terminal: term, Stdout: io.Discard})
	after, _ := os.ReadFile(p)
	if !bytes.Equal(before, after) {
		t.Fatal("cancel wrote configuration")
	}
}
func TestStartAlwaysSyncsAndRestartsIfActive(t *testing.T) {
	for _, active := range []string{"inactive", "active"} {
		sys := &fakeSystem{active: active}
		_, err := apply(t.Context(), Option{ConfigPath: profile(t), System: sys}, "start/restart")
		if err != nil {
			t.Fatal(err)
		}
		want := "user,sync,reload,start"
		if active == "active" {
			want = "user,sync,reload,restart"
		}
		if strings.Join(sys.calls, ",") != want {
			t.Fatal(sys.calls)
		}
	}
}
func TestAutostartDoesNotChangeRuntime(t *testing.T) {
	sys := &fakeSystem{}
	_, _ = apply(t.Context(), Option{System: sys}, "enable")
	_, _ = apply(t.Context(), Option{System: sys}, "disable")
	if strings.Join(sys.calls, ",") != "enable,disable" {
		t.Fatal(sys.calls)
	}
}
func TestUninstallOrderAndFailure(t *testing.T) {
	sys := &fakeSystem{}
	_, err := apply(t.Context(), Option{System: sys}, "uninstall")
	if err != nil || strings.Join(sys.calls, ",") != "uninstall" {
		t.Fatal(sys.calls, err)
	}
	sys = &fakeSystem{fail: true}
	_, err = apply(t.Context(), Option{System: sys}, "uninstall")
	if err == nil || len(sys.calls) != 1 {
		t.Fatal("failed removal continued")
	}
}

func TestUninstallMenuRequiresAChoice(t *testing.T) {
	for _, tc := range []struct {
		keys []string
		want string
	}{
		{[]string{"enter", "q"}, ""},
		{[]string{"down", "enter"}, "uninstall"},
		{[]string{"down", "down", "enter"}, "purge"},
	} {
		sys := &fakeSystem{}
		terminal := &fakeTerminal{keys: append([]string{"up", "enter"}, tc.keys...)}
		Run(t.Context(), Option{ConfigPath: profile(t), System: sys, Terminal: terminal, Stdout: io.Discard})
		if got := strings.Join(sys.calls, ","); got != tc.want {
			t.Fatalf("keys %v executed %q, want %q", tc.keys, got, tc.want)
		}
	}
}
func TestStatusIncludesRuntimeAndEnabled(t *testing.T) {
	sys := &fakeSystem{active: "active", enabled: "disabled"}
	lines := strings.Join(statusLines(t.Context(), Option{System: sys}), "\n")
	for _, v := range []string{"System: ", "Service: active", "Autostart: disabled", "Control: unknown"} {
		if !strings.Contains(lines, v) {
			t.Fatal(lines)
		}
	}
}
func TestNonTerminalOnlyShowsHelp(t *testing.T) {
	var out bytes.Buffer
	sys := &fakeSystem{}
	Run(t.Context(), Option{ConfigPath: profile(t), System: sys, Stdin: strings.NewReader("2\n"), Stdout: &out})
	if len(sys.calls) != 0 || !strings.Contains(out.String(), "interactive terminal") {
		t.Fatal("nonterminal executed an action")
	}
}
func TestFailureStaysInMenu(t *testing.T) {
	var out bytes.Buffer
	sys := &fakeSystem{fail: true}
	term := &fakeTerminal{keys: []string{"down", "down", "enter", "enter", "q"}}
	Run(t.Context(), Option{ConfigPath: profile(t), System: sys, Terminal: term, Stdout: &out})
	if !strings.Contains(out.String(), "fixture failure") {
		t.Fatal("missing failure feedback")
	}
}
func TestProfileRepairsCorruptFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "client.conf")
	os.WriteFile(p, []byte("broken"), 0600)
	term := &fakeTerminal{keys: []string{"enter", "localhost", "enter", "enter", key, "enter", "q"}}
	Run(t.Context(), Option{ConfigPath: p, System: &fakeSystem{}, Terminal: term, Stdout: io.Discard})
	if _, err := config.Load(p); err != nil {
		t.Fatal(err)
	}
	backups, _ := filepath.Glob(p + ".repair-*.bak")
	if len(backups) != 1 {
		t.Fatal("missing repair backup")
	}
}

func TestPackageRemovalPreservesProfilesUntilSuccess(t *testing.T) {
	userPath, systemPath := profile(t), profile(t)
	prior := ServiceConfigPath
	ServiceConfigPath = systemPath
	t.Cleanup(func() { ServiceConfigPath = prior })
	bin := t.TempDir()
	for name, script := range map[string]string{
		"dpkg-query": "echo 'weroxy-client: /usr/bin/weroxy-client'",
		"dpkg":       "exit \"$REMOVE_STATUS\"",
		"sudo":       "exec \"$@\"",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	t.Setenv("REMOVE_STATUS", "1")
	if err := removePackage(t.Context(), userPath, true); err == nil {
		t.Fatal("accepted failed removal")
	}
	t.Setenv("REMOVE_STATUS", "0")
	if err := removePackage(t.Context(), userPath, false); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{userPath, systemPath} {
		if _, err := config.Load(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := removePackage(t.Context(), userPath, true); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{userPath, systemPath} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatal("profile retained after explicit purge", err)
		}
	}
}

func TestExistingKeyHiddenUnlessRevealed(t *testing.T) {
	for _, reveal := range []bool{false, true} {
		keys := []string{"enter", "enter", "enter"}
		if reveal {
			keys = append(keys, "toggle-secret")
		}
		term := &fakeTerminal{keys: append(keys, "enter", "q")}
		var out bytes.Buffer
		path := profile(t)
		Run(t.Context(), Option{ConfigPath: path, System: &fakeSystem{}, Terminal: term, Stdout: &out})
		cfg, err := config.Load(path)
		if err != nil || cfg.Key != key || strings.Contains(out.String(), key) != reveal {
			t.Fatal("key masking or retention failed")
		}
	}
}

func TestRoutineActionReturnsToMenuAndHardeningBackIsSafe(t *testing.T) {
	sys := &fakeSystem{}
	var out bytes.Buffer
	// Stop once, go straight to Status, refresh it, then leave Hardening with Esc.
	keys := []string{"j", "j", "enter", "j", "enter", "r", "q", "j", "j", "j", "enter", "esc", "q"}
	called := false
	Run(t.Context(), Option{ConfigPath: profile(t), System: sys, Terminal: &fakeTerminal{keys: keys}, Stdout: &out, Action: func(string, []string) int { called = true; return 0 }})
	if called || strings.Join(sys.calls, ",") != "stop" || !strings.Contains(out.String(), "Service status") || !strings.Contains(out.String(), "Inspect risks") {
		t.Fatal(sys.calls, called)
	}
}
