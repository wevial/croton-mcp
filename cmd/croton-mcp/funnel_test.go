//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/internal/owneroauth"
)

const funnelNodeJSON = `{"BackendState":"Running","Self":{"ID":"node.test","DNSName":"croton.tail.test.","CapMap":{
	"https":null,"funnel":[],"https://tailscale.com/cap/funnel-ports?ports=440-445,8443":null}},
	"CertDomains":["croton.tail.test"]}`

// Both status commands read the same configuration, as they do on the node.
const funnelScript = `#!/bin/sh
set -eu
cd "${0%/*}"
# Snapshot Croton's own probe result as soon as the publication command starts.
if [ "$1 ${2-}" = 'funnel --bg' ]; then
  base=$(cat base-path)
  expected="GET $4$base/mcp croton.tail.test 401 Bearer resource_metadata=\"https://croton.tail.test/.well-known/oauth-protected-resource$base/mcp\""
  if [ ! -f probe-response ] || ! IFS= read -r response < probe-response || [ "$response" != "$expected" ]; then
    printf '%s\n' 'publication started before Croton received the expected bearer challenge' >> calls
  fi
fi
printf '%s\n' "$*" >> calls
case "$1 ${2-}" in
  'funnel --bg'|'funnel --https=443')
    if [ -f version-warning ] || [ -f prompt ]; then
      printf 'Warning: client version "1.104.5-tabc" != tailscaled server version "1.104.6-tdef"\n' >&2
    fi ;;
esac
case "$*" in
  version) exec cat version ;;
  'status --json') exec cat node ;;
  'serve status --json')
    if [ -f drift-after-probe ] && [ -f probe-response ]; then cp drift-after-probe config; fi
    exec cat config ;;
  'funnel status --json')
    if [ -f hold-readback ]; then
      touch reading-removal
      while [ -f hold-readback ]; do sleep 0.01; done
    fi
    if [ -f inconsistent ]; then exec cat inconsistent; fi
    if [ -f published ] && [ -f fail-readback ]; then
      rm fail-readback
      exit 1
    fi
    cat config
    if [ -f published ]; then touch readback; fi ;;
  'funnel --bg --https=443 '*)
    [ "$#" = 4 ] && [ "$4" = "$(cat target)" ] || exit 2
    if [ -f prompt ]; then
      printf 'To enable Funnel, visit private.test\n' >&2
      exec sleep 30
    fi
    cp owned config
    touch published
    if [ -f fail-publish ]; then exit 1; fi
    printf 'Available on the internet:\n'
    ;;
  'funnel --https=443 off')
    if [ -f version-warning ]; then sleep 0.05; fi
    if [ ! -f keep-route ]; then cp before config; fi
    if [ -f hold-after-off ]; then mv hold-after-off hold-readback; fi
    if [ -f fail-off ]; then exit 1; fi ;;
  *) exit 2 ;;
esac
`

type funnelFixture struct {
	dir, state, target, owned string
	args                      []string
}

func (f funnelFixture) write(t *testing.T, name, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, name), []byte(data), 0700); err != nil {
		t.Fatal(err)
	}
}

func (f funnelFixture) calls(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.dir, "calls"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

func acceptFunnel(ctx context.Context, funnel tailscaleFunnel) error {
	return readFunnelApproval(ctx, strings.NewReader("yes\n"), io.Discard, funnel)
}

func newFunnelFixture(t *testing.T, config string) funnelFixture {
	t.Helper()
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := probe.Addr().String()
	probe.Close()

	f := funnelFixture{dir: t.TempDir(), state: httpStateDir(t), target: "http://" + address}
	f.args = []string{"serve", "--public=tailscale", "--authorizer", "owner", "--config", config, "--state-dir", f.state, "--bind", address}
	f.write(t, "tailscale", funnelScript)
	f.write(t, "version", "1.104.5\n  long version: 1.104.5-fixture\n")
	f.write(t, "node", funnelNodeJSON)
	// Existing handlers and their case-sensitive mounts must survive publication and removal.
	const otherWeb = `"croton.tail.test:8443":{"Handlers":{
		"/api":{"Proxy":"http://127.0.0.1:3000","AcceptAppCaps":["example.test/cap/read"]},
		"/API":{"Text":"upper"},"/files":{"Path":"/srv/files"},"/old":{"Redirect":"/api"}}}`
	const service = `"Services":{"svc:example":{"TCP":{"443":{"HTTPS":true}}}},`
	const before = `{` + service + `"TCP":{"8443":{"HTTPS":true}},"AllowFunnel":null,"Web":{` + otherWeb + `}}`
	f.write(t, "config", before)
	f.write(t, "before", before)
	f.write(t, "target", f.target)
	f.write(t, "base-path", "")
	f.owned = fmt.Sprintf(`{`+service+`"TCP":{"8443":{"HTTPS":true},"443":{"HTTPS":true}},
		"AllowFunnel":{"croton.tail.test:443":true},"Web":{"croton.tail.test:443":{"Handlers":{"/":{"Proxy":%q}}},%s}}`, f.target, otherWeb)
	f.write(t, "owned", f.owned)
	t.Setenv("PATH", f.dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return f
}

var preflightCalls = []string{"version", "status --json", "serve status --json", "funnel status --json"}

const publishCallPrefix = "funnel --bg --https=443 "
const offCall = "funnel --https=443 off"

func TestFunnelServePreflight(t *testing.T) {
	const occupied = " configuration occupies port 443. Move it to another port or use a dedicated node"
	const web8443 = `{"TCP":{"8443":{"HTTPS":true}},"Web":{"private.test:8443":{"Handlers":{"/":%s}}}}`
	config := writeServerConfig(t, fixtureBridge(t))
	for _, tc := range []struct{ name, file, data, diagnostic string }{
		{"old CLI", "version", "1.104.4", "1.104.5"},
		{"unreadable version", "version", "private.test", "1.104.5"},
		{"background", "config", `{"TCP":{"443":{"HTTPS":true}}}`, "Serve TCP" + occupied},
		{"foreground", "config", `{"Foreground":{"private.test":{"TCP":{"443":{"HTTP":true}}}}}`, "foreground Serve/Funnel: Serve TCP" + occupied},
		{"Web", "config", `{"Web":{"private.test:443":{"Handlers":{"/":{"Text":"private.test"}}}}}`, "Serve Web" + occupied},
		{"Funnel", "config", `{"AllowFunnel":{"private.test:443":true}}`, "AllowFunnel" + occupied},
		{"missing node ID", "node", strings.Replace(funnelNodeJSON, `"ID":"node.test",`, "", 1), "Run tailscale"},
		{"null node ID", "node", strings.Replace(funnelNodeJSON, `"node.test"`, "null", 1), "Run tailscale"},
		{"empty node ID", "node", strings.Replace(funnelNodeJSON, `"node.test"`, `""`, 1), "Run tailscale"},
		{"missing HTTPS", "node", strings.Replace(funnelNodeJSON, `"https":null,`, "", 1), "eligibility"},
		{"missing Funnel", "node", strings.Replace(funnelNodeJSON, `"funnel":[]`, `"other":[]`, 1), "eligibility"},
		{"wrong ports", "node", strings.Replace(funnelNodeJSON, "440-445", "1443", 1), "443"},
		{"invalid ports", "node", strings.Replace(funnelNodeJSON, "440-445", "443,invalid", 1), "443"},
		{"wrong certificate", "node", strings.Replace(funnelNodeJSON, `["croton.tail.test"]`, `["private.test"]`, 1), "certificate"},
		{"unsafe DNS", "node", strings.ReplaceAll(funnelNodeJSON, "croton.tail", `bad\nprivate.test`), "Run tailscale"},
		{"unreadable status", "node", "", "Run tailscale"},
		{"truncated config", "config", `{"TCP":`, "Run tailscale"},
		{"wrong shape", "config", "null", "Run tailscale"},
		{"duplicate field", "config", `{"TCP":{"443":{}},"TCP":{}}`, "Run tailscale"},
		{"ambiguous field", "config", `{"TCP":{"443":{}},"tcp":{}}`, "Run tailscale"},
		{"ambiguous handler", "config", `{"Web":{"private.test:8443":{"Handlers":{"/api":{"Text":"x","text":"y"}}}}}`, "Run tailscale"},
		{"duplicate mount", "config", `{"Web":{"private.test:8443":{"Handlers":{"/api":{"Text":"x"},"/api":{"Text":"y"}}}}}`, "Run tailscale"},
		{"targetless handler", "config", fmt.Sprintf(web8443, `{}`), "Run tailscale"},
		{"multiple handler targets", "config", fmt.Sprintf(web8443, `{"Text":"x","Redirect":"/other"}`), "Run tailscale"},
		{"invalid handler target", "config", fmt.Sprintf(web8443, `{"Proxy":true}`), "Run tailscale"},
		{"invalid port", "config", `{"AllowFunnel":{"private.test":true}}`, "Run tailscale"},
		{"inconsistent status", "inconsistent", "{}", "changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFunnelFixture(t, config)
			f.write(t, tc.file, tc.data)
			err := runCLI(t.Context(), f.args, io.Discard, owneroauth.Defaults(), func(context.Context, tailscaleFunnel) error {
				t.Fatal("preflight reached approval")
				return errDeclined
			})
			if err == nil || !strings.Contains(err.Error(), tc.diagnostic) || strings.Contains(err.Error(), "private.test") {
				t.Fatalf("unexpected refusal: %v", err)
			}
			calls := f.calls(t)
			if len(calls) > len(preflightCalls) || !slices.Equal(calls, preflightCalls[:len(calls)]) {
				t.Fatalf("unexpected commands %q", calls)
			}
		})
	}
}

func TestFunnelServeStaleRoute(t *testing.T) {
	f := newFunnelFixture(t, writeServerConfig(t, fixtureBridge(t)))
	f.write(t, "config", f.owned)

	err := runCLI(t.Context(), f.args, io.Discard, owneroauth.Defaults(), func(context.Context, tailscaleFunnel) error {
		return errDeclined
	})
	if err != errDeclined {
		t.Fatalf("expected restart to offer recovery for the previously published route, got %v", err)
	}
}

func TestFunnelServeRefuse(t *testing.T) {
	config := writeServerConfig(t, fixtureBridge(t))
	for _, tc := range []struct{ name, from, to string }{
		{"foreign host", "croton.tail.test:443", "other.tail.test:443"},
		{"foreign target", `"/":{"Proxy":"http://`, `"/":{"Proxy":"https://`},
		{"extra mount", `"Handlers":{"/":`, `"Handlers":{"/extra":{"Text":"extra"},"/":`},
		{"extra handler option", `"/":{"Proxy"`, `"/":{"AcceptAppCaps":[],"Proxy"`},
		{"extra TCP option", `,"443":{"HTTPS":true}`, `,"443":{"HTTPS":true,"HTTP":false}`},
		{"foreground 443", `"Web":`, `"Foreground":{"session.test":{"TCP":{"443":{"HTTPS":true}}}},"Web":`},
		{"non-Funnel 443", `"croton.tail.test:443":true`, `"croton.tail.test:443":false`},
		{"additional 443 host", `"AllowFunnel":{`, `"AllowFunnel":{"other.tail.test:443":true,`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFunnelFixture(t, config)
			f.write(t, "config", strings.ReplaceAll(f.owned, tc.from, tc.to))

			err := runCLI(t.Context(), f.args, io.Discard, owneroauth.Defaults(), func(context.Context, tailscaleFunnel) error {
				t.Fatal("offered recovery for a different configuration")
				return errDeclined
			})
			if calls := f.calls(t); err == nil || !slices.Equal(calls, preflightCalls) {
				t.Fatalf("expected refusal at preflight, got %v, calls %q", err, calls)
			}
		})
	}

	t.Run("no terminal", func(t *testing.T) {
		f := newFunnelFixture(t, config)
		f.write(t, "config", f.owned)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		cmd := exec.CommandContext(ctx, os.Args[0], f.args...)
		cmd.Env = append(os.Environ(), runMainEnv+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		cmd.Stdin = strings.NewReader("yes\n")
		output, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(output), "owner terminal") || !slices.Equal(f.calls(t), preflightCalls) {
			t.Fatalf("expected refusal without a terminal, got %v, %q", err, output)
		}
	})
}

func TestFunnelServeApproval(t *testing.T) {
	config := writeServerConfig(t, fixtureBridge(t))
	for _, tc := range []struct {
		name, answer string
		stale        bool
	}{
		{"no", "no\n", true}, {"EOF", "", true}, {"partial", "yes", true}, {"cancel", "", true},
		{"occupied after yes", "yes\n", false}, {"new origin after yes", "yes\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFunnelFixture(t, config)
			if tc.stale {
				f.write(t, "config", f.owned)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			confirm := func(ctx context.Context, funnel tailscaleFunnel) error {
				var display bytes.Buffer
				var err error
				if tc.name == "cancel" {
					r, w := net.Pipe()
					defer r.Close()
					defer w.Close()

					done := make(chan error, 1)
					go func() { done <- readFunnelApproval(ctx, r, &display, funnel) }()

					// The synchronous write returns once the prompt has read this partial line.
					if err := w.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
						t.Fatal(err)
					}
					if _, err := io.WriteString(w, "y"); err != nil {
						t.Fatalf("waiting for approval to read input: %v", err)
					}
					cancel()

					select {
					case err = <-done:
						if !errors.Is(err, context.Canceled) {
							t.Fatalf("expected prompt cancellation, got %v", err)
						}
					case <-time.After(2 * time.Second):
						t.Fatal("canceled prompt still waiting for input")
					}
				} else {
					err = readFunnelApproval(ctx, strings.NewReader(tc.answer), &display, funnel)
				}

				review, prompt, _ := strings.Cut(display.String(), "Type yes")
				if prompt == "" {
					t.Fatal("missing confirmation")
				}
				if tc.stale && (!strings.Contains(review, "https://croton.tail.test:443/ -> "+f.target) ||
					!strings.Contains(prompt, "clear the existing route and republish")) {
					t.Fatalf("missing route or recovery action in prompt: %s", &display)
				}
				for _, want := range []string{"https://croton.tail.test", f.target, "All routes on port 443", "exclusive operator control",
					"/mcp,", "/.well-known/oauth-protected-resource/mcp,", "/.well-known/oauth-authorization-server,", "/register,",
					"/authorize,", "/token,", "/owner/signin,", "/owner/finish\n"} {
					if !strings.Contains(review, want) {
						t.Errorf("review is missing %q", want)
					}
				}
				if strings.Contains(review, "/owner/pair") {
					t.Error("review lists the removed pairing route")
				}
				switch tc.name {
				case "occupied after yes":
					f.write(t, "config", `{"Foreground":{"session.test":{"TCP":{"443":{"HTTPS":true}}}}}`)
				case "new origin after yes":
					f.write(t, "node", strings.ReplaceAll(funnelNodeJSON, "croton.tail", "other.tail"))
				}
				return err
			}

			if err := runCLI(ctx, f.args, io.Discard, owneroauth.Defaults(), confirm); err == nil {
				t.Fatal("started without a current approval")
			}
			want := preflightCalls
			if tc.answer == "yes\n" {
				want = slices.Concat(preflightCalls, preflightCalls)
			}
			if calls := f.calls(t); !slices.Equal(calls, want) {
				t.Fatalf("unexpected commands %q", calls)
			}
			if files, err := os.ReadDir(f.state); err != nil || len(files) != 0 {
				t.Fatal("approval refusal changed owner state")
			}
		})
	}
}

type recordingFunnelTransport struct {
	http.RoundTripper
	responseFile string
}

func (r recordingFunnelTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.RoundTripper.RoundTrip(req)
	if err != nil {
		return nil, err
	}

	line := fmt.Sprintf("%s %s %s %d %s\n", req.Method, req.URL, req.Host, resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	if err := os.WriteFile(r.responseFile, []byte(line), 0600); err != nil {
		resp.Body.Close()
		return nil, err
	}

	return resp, nil
}

func (f funnelFixture) recordProbe(t *testing.T) string {
	path := filepath.Join(f.dir, "probe-response")
	transport := funnelProbeTransport
	funnelProbeTransport = recordingFunnelTransport{transport, path}
	t.Cleanup(func() { funnelProbeTransport = transport })
	return path
}

func (f funnelFixture) start(t *testing.T) (context.CancelFunc, <-chan error) {
	f.recordProbe(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	done := make(chan error, 1)
	go func() {
		defer close(done)
		done <- runCLI(ctx, f.args, io.Discard, owneroauth.Defaults(), acceptFunnel)
	}()

	return cancel, done
}

func TestFunnelServeRecover(t *testing.T) {
	f := newFunnelFixture(t, writeServerConfig(t, fixtureBridge(t)))
	f.write(t, "config", f.owned)
	f.write(t, "hold-after-off", "")
	f.write(t, "base-path", "/croton")
	f.args = append(f.args, "--base-path", "/croton")

	cancel, done := f.start(t)
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	// The bind is reserved, but HTTP must wait for the second removal readback.
	waitForMarker(t, filepath.Join(f.dir, "reading-removal"))
	conn, err := net.DialTimeout("tcp", strings.TrimPrefix(f.target, "http://"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := io.WriteString(conn, "GET /croton/mcp HTTP/1.1\r\nHost: croton.tail.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var first [1]byte
	if _, err := conn.Read(first[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("backend handled connection before removal readback: %v", err)
	}
	if err := os.Remove(filepath.Join(f.dir, "hold-readback")); err != nil {
		t.Fatal(err)
	}

	waitForMarker(t, filepath.Join(f.dir, "readback"))
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	checkNodeAndConfig := preflightCalls[1:]
	checkConfig := preflightCalls[2:]
	off := []string{offCall}
	publish := []string{publishCallPrefix + f.target}
	want := slices.Concat(preflightCalls, checkNodeAndConfig, off, checkConfig,
		checkNodeAndConfig, publish, checkConfig, checkNodeAndConfig, off, checkConfig)
	if calls := f.calls(t); !slices.Equal(calls, want) {
		t.Fatalf("commands %q, want %q", calls, want)
	}
}

func TestFunnelServeLifecycle(t *testing.T) {
	config := writeServerConfig(t, fixtureBridge(t))
	for _, tc := range []struct {
		name, diagnostic string
		serves, removes  bool
	}{
		{"stop", "", true, true},
		{"version-warning", "", true, true},
		{"fail-publish", "Tailscale", false, true},
		{"fail-readback", "verified", false, true},
		{"wrong readback", "verified", false, false},
		{"other mount", "ownership", true, false},
		{"different node", "ownership", true, false},
		{"empty node ID", "ownership", true, false},
		{"replaced target", "ownership", true, false},
		{"changed foreground", "ownership", true, false},
		{"unreadable at stop", "ownership", true, false},
		{"keep-route", "removal", true, true},
		{"prompt", "eligibility", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFunnelFixture(t, config)
			f.write(t, tc.name, "")
			if tc.name == "wrong readback" {
				f.write(t, "owned", `{"AllowFunnel":{"croton.tail.test:443":true}}`)
			}

			cancel, done := f.start(t)
			defer func() {
				cancel()
				<-done
			}()

			if tc.serves {
				waitForMarker(t, filepath.Join(f.dir, "readback"))
				switch tc.name {
				case "different node":
					f.write(t, "node", strings.Replace(funnelNodeJSON, "node.test", "other.test", 1))
				case "empty node ID":
					f.write(t, "node", strings.Replace(funnelNodeJSON, `"node.test"`, `""`, 1))
				case "other mount":
					f.write(t, "config", strings.Replace(f.owned, `"Handlers":{`, `"Handlers":{"/private":{"Text":"private.test"},`, 1))
				case "replaced target":
					f.write(t, "config", strings.Replace(f.owned, f.target, "http://127.0.0.1:9000", 1))
				case "changed foreground":
					f.write(t, "config", strings.Replace(f.owned, `"Web":`, `"Foreground":{"private.test":{"TCP":{"443":{"HTTP":true}}}},"Web":`, 1))
				case "unreadable at stop":
					f.write(t, "config", "private.test")
				}
				cancel()
			}
			err := <-done
			if tc.diagnostic == "" && err != nil || tc.diagnostic != "" && (err == nil || !strings.Contains(err.Error(), tc.diagnostic)) {
				t.Fatalf("unexpected exit: %v", err)
			}
			if err != nil && strings.Contains(err.Error(), "private.test") {
				t.Fatal("Tailscale output leaked")
			}

			want := slices.Concat(preflightCalls, preflightCalls, []string{publishCallPrefix + f.target})
			readback := preflightCalls[2:]
			if tc.serves || tc.name == "fail-readback" || tc.name == "wrong readback" {
				want = append(want, readback...)
			}
			want = append(want, "status --json")
			if tc.name != "different node" && tc.name != "empty node ID" {
				want = append(want, "serve status --json")
				if tc.name != "unreadable at stop" {
					want = append(want, "funnel status --json")
				}
			}
			if tc.removes {
				want = append(want, offCall)
				want = append(want, readback...)
			}
			if calls := f.calls(t); !slices.Equal(calls, want) {
				t.Fatalf("commands %q, want %q", calls, want)
			}

			conn, err := net.DialTimeout("tcp", strings.TrimPrefix(f.target, "http://"), time.Second)
			if err == nil {
				conn.Close()
				t.Fatal("backend still accepts connections after exit")
			}
		})
	}

	const metadata = `Bearer resource_metadata="https://croton.tail.test/.well-known/oauth-protected-resource`
	for _, tc := range []struct{ name, challenge string }{
		{"different resource path", metadata + `/other/mcp"`},
		{"added scope", metadata + `/mcp", scope="mail.read"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFunnelFixture(t, config)
			var funnel tailscaleFunnel
			err := runCLI(t.Context(), f.args, io.Discard, owneroauth.Defaults(), func(_ context.Context, approved tailscaleFunnel) error {
				funnel = approved
				return errDeclined
			})
			if err != errDeclined {
				t.Fatal(err)
			}
			listener, err := net.Listen("tcp", strings.TrimPrefix(f.target, "http://"))
			if err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err = funnel.serve(ctx, listener, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("WWW-Authenticate", tc.challenge)
				w.WriteHeader(http.StatusUnauthorized)
			}))
			if err == nil || !strings.Contains(err.Error(), "expected bearer challenge") {
				t.Fatalf("unexpected exit: %v", err)
			}
			if calls := f.calls(t); !slices.Equal(calls, preflightCalls) {
				t.Fatalf("commands %q after a wrong challenge, want %q", calls, preflightCalls)
			}
		})
	}
}

func TestFunnelServeRecheck(t *testing.T) {
	config := writeServerConfig(t, fixtureBridge(t))
	for _, tc := range []struct {
		name, file, data, diagnostic string
		off, probed                  bool
	}{
		{"node ID", "node", strings.Replace(funnelNodeJSON, "node.test", "other.test", 1), "changed", false, false},
		{"DNS", "node", strings.ReplaceAll(funnelNodeJSON, "croton.tail", "other.tail"), "changed", false, false},
		{"other port", "", "", "changed", false, false},
		{"only Funnel status changed", "inconsistent", "{}", "changed", false, false},
		{"busy bind", "", "", "listener unavailable", false, false},
		{"failed off", "fail-off", "", "removal", true, false},
		{"lost other port", "before", "{}", "removal", true, false},
		{"drift after probe", "drift-after-probe", "{}", "changed", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFunnelFixture(t, config)
			f.write(t, "config", f.owned)
			probe := f.recordProbe(t)

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err := runCLI(ctx, f.args, io.Discard, owneroauth.Defaults(), func(ctx context.Context, funnel tailscaleFunnel) error {
				if err := acceptFunnel(ctx, funnel); err != nil {
					return err
				}

				switch tc.name {
				case "other port":
					f.write(t, "config", strings.ReplaceAll(f.owned, "8443", "9443"))
				case "busy bind":
					listener, err := net.Listen("tcp", strings.TrimPrefix(f.target, "http://"))
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { listener.Close() })
				default:
					f.write(t, tc.file, tc.data)
				}
				return nil
			})

			if err == nil || !strings.Contains(err.Error(), tc.diagnostic) {
				t.Fatalf("unexpected recovery result: %v", err)
			}
			calls := f.calls(t)
			if slices.Contains(calls, publishCallPrefix+f.target) || slices.Contains(calls, offCall) != tc.off {
				t.Fatalf("unexpected mutation in %q", calls)
			}
			if _, err := os.Stat(probe); tc.probed && err != nil || !tc.probed && !os.IsNotExist(err) {
				t.Fatalf("expected probe=%t, stat returned %v", tc.probed, err)
			}
		})
	}
}

func TestFunnelServeBind(t *testing.T) {
	config := writeServerConfig(t, fixtureBridge(t))
	for _, bind := range []string{"127.0.0.2:8787", "[::ffff:127.0.0.1]:8787", "[::1]:8787"} {
		t.Run(bind, func(t *testing.T) {
			f := newFunnelFixture(t, config)
			f.args[len(f.args)-1] = bind
			asked := false
			err := runCLI(t.Context(), f.args, io.Discard, owneroauth.Defaults(), func(_ context.Context, funnel tailscaleFunnel) error {
				asked = true
				if funnel.target != "http://"+bind {
					t.Errorf("approval target %q", funnel.target)
				}
				return errDeclined
			})

			if bind == "[::1]:8787" {
				if !asked || err != errDeclined {
					t.Fatalf("IPv6 loopback approval: %v", err)
				}
				return
			}
			if asked || err == nil || !strings.Contains(err.Error(), "--bind=127.0.0.1:8787") {
				t.Fatalf("incompatible bind reached approval or lacked a usable bind: %v", err)
			}
		})
	}
}
