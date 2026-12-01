//go:build linux || darwin

package main

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/internal/owneroauth"
)

func TestTailnetServeOrigin(t *testing.T) {
	for raw, want := range map[string]string{
		"https://node.tail.test":           "https://node.tail.test",
		"https://node.tail.test:8443":      "https://node.tail.test:8443",
		"https://node.tail.test:":          "https://node.tail.test",
		"https://xn--mnchen-3ya.tail.test": "https://xn--mnchen-3ya.tail.test",
		"https://100.64.0.1":               "https://100.64.0.1",
		"https://100.64.0.1:8443":          "https://100.64.0.1:8443",
		"https://[fd7a:115c:a1e0::1]:8443": "https://[fd7a:115c:a1e0::1]:8443",
		"https://[FD7A:115C:A1E0:0:0::1]":  "https://[fd7a:115c:a1e0::1]",
		"https://[::ffff:100.64.0.1]":      "https://[::ffff:6440:1]",
	} {
		if got, err := parsePrivateOrigin(raw); err != nil || got != want {
			t.Errorf("parsePrivateOrigin(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}

	for _, raw := range []string{
		"", "node.tail.test", "http://node.tail.test", "https://", "https://:8443",
		"https://node.tail.test:443", "https://node.tail.test:0",
		"https://node.tail.test:08443", "https://node.tail.test:65536", "https://node.tail.test/",
		"https://node.tail.test/approve", "https://node.tail.test?", "https://node.tail.test#",
		"https://owner@node.tail.test", "https://Node.tail.test", "https://node.tail.test.",
		"https://node..test", "https://node_tail.test", "https://-node.tail.test", "https://münchen.tail.test",
		"https://node.123", "https://100.064.0.1", "https://0x64.0x40.0.1", "https://[fe80::1%25eth0]",
		"https://fd7a:115c:a1e0::1", "https://node%2Etail.test",
	} {
		t.Run(raw, func(t *testing.T) {
			args := []string{"serve", "--tailnet-url", raw}
			if err := run(t.Context(), args, io.Discard, owneroauth.Defaults()); err == nil || err.Error() != "invalid arguments" {
				t.Fatal("invalid tailnet origin did not fail flag parsing")
			}
		})
	}
}

func TestTailnetServeStartup(t *testing.T) {
	config := writeServerConfig(t, fixtureBridge(t))
	dir := httpStateDir(t)
	tlsDir := t.TempDir()
	testTLS(t, tlsDir)
	cert, key := filepath.Join(tlsDir, "cert.pem"), filepath.Join(tlsDir, "key.pem")
	cli := t.TempDir()
	if err := os.WriteFile(filepath.Join(cli, "tailscale"), []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", cli)

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bind := probe.Addr().String()
	probe.Close()

	const (
		badBind   = "use --tailnet-bind with this node's Tailscale IP and a port other than 443"
		badOrigin = "tailnet approval needs --tailnet-url and --tailnet-id"
		badOwner  = "use --tailnet-owner with the owner's numeric Tailscale user ID"
		badPort   = "--tailnet-url must use the port of --tailnet-bind"
	)
	serve := func(flags map[string]string) []string {
		args := []string{"serve", "--config", config, "--authorizer", "owner", "--state-dir", dir, "--bind", bind}
		for name, value := range flags {
			args = append(args, "--"+name, value)
		}
		return args
	}
	valid := func(edit map[string]string) map[string]string {
		flags := map[string]string{
			"tailnet-bind": "100.64.0.0:8443", "tailnet-url": "https://node.tail.test:8443", "tailnet-id": "Towner.test",
			"tailnet-owner": "7", "tailnet-tls-cert": cert, "tailnet-tls-key": key,
		}
		for name, value := range edit {
			if value == "" {
				delete(flags, name)
			} else {
				flags[name] = value
			}
		}
		return flags
	}

	type startup struct {
		name  string
		flags map[string]string
		want  string
	}
	tests := []startup{
		{"id only", map[string]string{"tailnet-id": "Towner.test"}, badBind},
		{"owner only", map[string]string{"tailnet-owner": "7"}, badBind},
		{"cert only", map[string]string{"tailnet-tls-cert": cert}, badBind},
		{"missing url", valid(map[string]string{"tailnet-url": ""}), badOrigin},
		{"missing id", valid(map[string]string{"tailnet-id": ""}), badOrigin},
		{"bad id", valid(map[string]string{"tailnet-id": "T owner"}), badOrigin},
		{"default port", valid(map[string]string{"tailnet-url": "https://node.tail.test"}), badPort},
		{"other port", valid(map[string]string{"tailnet-url": "https://node.tail.test:9443"}), badPort},
		{"missing owner", valid(map[string]string{"tailnet-owner": ""}), badOwner},
		{"missing cert", valid(map[string]string{"tailnet-tls-cert": ""}), "tailnet TLS unavailable"},
		{"missing key", valid(map[string]string{"tailnet-tls-key": ""}), "tailnet TLS unavailable"},
		{"swapped TLS", valid(map[string]string{"tailnet-tls-cert": key, "tailnet-tls-key": cert}), "tailnet TLS unavailable"},
		// Neither address is ever assigned to a node, so validation passes and binding fails.
		{"IPv4", valid(nil), "tailnet listener unavailable"},
		{"IPv6", valid(map[string]string{"tailnet-bind": "[fd7a:115c:a1e0::]:8443", "tailnet-url": "https://[fd7a:115c:a1e0::1]:8443"}), "tailnet listener unavailable"},
	}
	for _, bad := range []string{
		"100.64.0.1", "100.64.0.1:0", "100.64.0.1:443", "[fd7a:115c:a1e0::1]:443", "100.64.0.1:65536", ":8443", "0.0.0.0:8443", "[::]:8443", "127.0.0.1:8443",
		"192.0.2.1:8443", "100.63.255.255:8443", "100.128.0.1:8443", "[fd7a:115c:a1e1::1]:8443",
		"[fd7a:115c:a1e0::1%eth0]:8443", "[::ffff:100.64.0.1]:8443", "node.tail.test:8443",
	} {
		tests = append(tests, startup{"bind " + bad, valid(map[string]string{"tailnet-bind": bad}), badBind})
	}
	for _, bad := range []string{"0", "-7", "07", "+7", "owner.test", "9223372036854775808"} {
		tests = append(tests, startup{"owner " + bad, valid(map[string]string{"tailnet-owner": bad}), badOwner})
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			if err := run(ctx, serve(test.flags), io.Discard, owneroauth.Defaults()); err == nil || err.Error() != test.want {
				t.Fatalf("startup error = %v, want %s", err, test.want)
			}
		})
	}

	t.Run("missing CLI", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		if err := run(t.Context(), serve(valid(nil)), io.Discard, owneroauth.Defaults()); err == nil || err.Error() != "cannot find the Tailscale CLI. Check PATH" {
			t.Fatalf("startup error = %v, want missing CLI", err)
		}
	})

	t.Run("settings", func(t *testing.T) {
		tailnet := owneroauth.Tailnet{Origin: "https://node.tail.test:8443", TailnetID: "Towner.test"}
		private, err := tailnetApproval("100.64.0.1:8443", "7", cert, key, &tailnet)
		if err != nil {
			t.Fatal(err)
		}
		if private.address.String() != "100.64.0.1:8443" || len(private.tls.Certificates) != 1 ||
			tailnet.Owner != 7 || tailnet.CLI != filepath.Join(cli, "tailscale") {
			t.Fatal("tailnet approval did not carry the validated settings")
		}
	})
}
