//go:build linux || darwin

package owneroauth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"
)

func TestOwnerPages(t *testing.T) {
	request := func(a *Authority, method, path string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, issuer+path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", issuer)
		for _, c := range cookies {
			r.AddCookie(c)
		}

		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}

	contains := func(t *testing.T, body string, parts ...string) {
		t.Helper()
		for _, part := range parts {
			if !strings.Contains(body, part) {
				t.Errorf("missing %q", part)
			}
		}
	}

	checkPage := func(t *testing.T, w *httptest.ResponseRecorder, status int, scripted bool, parts ...string) string {
		t.Helper()

		if w.Code != status || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Fatalf("expected an HTML page with status %d, got %d %s", status, w.Code, w.Header().Get("Content-Type"))
		}

		body := w.Body.String()
		style := regexp.MustCompile(`<style nonce="([A-Za-z0-9_-]+)">`).FindStringSubmatch(body)
		if style == nil || !strings.Contains(body, "<main>") || !strings.Contains(body, "prefers-color-scheme") {
			t.Fatal("missing shared layout or style nonce")
		}
		policy := strings.Split(w.Header().Get("Content-Security-Policy"), "; ")
		for _, rule := range []string{"default-src 'none'", "script-src 'nonce-" + style[1] + "'", "style-src 'nonce-" + style[1] + "'"} {
			if !slices.Contains(policy, rule) {
				t.Fatalf("missing CSP directive %s", strings.Fields(rule)[0])
			}
		}
		if scripted && !strings.Contains(body, `<script nonce="`+style[1]+`">`) {
			t.Fatal("missing script with the response nonce")
		}

		contains(t, body, parts...)
		return body
	}

	t.Run("Approve", func(t *testing.T) {
		a := openTest(t, privateDir(t), Defaults())
		owner, err := a.claim(startWindow(t, a).Fragment)
		if err != nil {
			t.Fatal(err)
		}

		const name = "Reader <em>sample.test</em>\n"
		redirect := "https://client.test/callback?tag=" + strings.Repeat("x", 1700) + "&source=owner"
		id := registerClient(t, a, registration{Name: name, Redirects: []string{redirect}})
		auth := request(a, "GET", "/authorize?"+authorizationQuery(id, redirect).Encode(), nil)
		req := a.window.requests[id]
		if auth.Code != http.StatusOK || req == nil {
			t.Fatal("authorization request failed")
		}

		form := url.Values{"request": {req.requestID}, "owner": {owner}}
		w := request(a, "POST", "/owner/signin", form, auth.Result().Cookies()...)
		body := checkPage(t, w, http.StatusOK, true)
		if strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action") {
			t.Error("approval form must allow /owner/finish to redirect to the client's origin")
		}

		contains(t, html.UnescapeString(body), strconv.QuoteToASCII(name), strconv.QuoteToASCII(redirect))
		if strings.Contains(body, "<em>sample.test</em>") {
			t.Error("unescaped client name")
		}
		contains(t, body, `id="comparison-code"><strong>`+req.comparison+"</strong></code>", `type="button" id="copy-code">Copy code</button>`,
			`action="finish"`, `name="request" value="`+req.requestID+`"`, `name="owner" value="`+owner+`"`, "Continue after approval</button>")
		testCopyCode(t, body, req.comparison)
	})

	t.Run("Layout", func(t *testing.T) {
		a := openTest(t, privateDir(t), Defaults())
		link := startWindow(t, a)
		checkPage(t, request(a, "GET", link.Path, nil), http.StatusOK, true,
			`method="post"`, `name="handoff"`, "Pair this browser</button>", "location.hash.slice(1)", "history.replaceState(")

		w := request(a, "POST", link.Path, url.Values{"handoff": {link.Fragment}})
		checkPage(t, w, http.StatusOK, true, `data-owner="`+a.window.owner+`"`, `localStorage.setItem("croton-owner", document.body.dataset.owner)`)

		id := registerClient(t, a, registration{Redirects: []string{nativeRedirect}})
		w = request(a, "GET", "/authorize?"+authorizationQuery(id, nativeRedirect).Encode(), nil)
		signin := checkPage(t, w, http.StatusOK, true)
		contains(t, signin, `method="post" action="owner/signin"`, `name="request" value="`+a.window.requests[id].requestID+`"`,
			`name="owner"`, `localStorage.getItem("croton-owner")`, "form.submit()")
	})

	t.Run("Refused", func(t *testing.T) {
		const base = "/croton"
		now := time.Now()
		settings := Defaults()
		settings.BasePath = base
		settings.Now = func() time.Time { return now }
		a := openTest(t, privateDir(t), settings)

		const detail = "private-client.test"
		checkRefused := func(w *httptest.ResponseRecorder, sensitive ...string) {
			t.Helper()
			body := checkPage(t, w, http.StatusForbidden, false, "Sign-in was refused",
				"approval is pending", "blocks new pairing", "Wait for its code to expire before retrying", "Run <code>croton-mcp pair</code> again")
			for _, value := range append(sensitive, detail) {
				if strings.Contains(body, value) {
					t.Fatal("refusal disclosed request details")
				}
			}
		}
		checkRefused(request(a, "GET", base+"/owner/pair", nil))
		checkRefused(request(a, "GET", base+"/authorize?client_id="+detail, nil))

		register := httptest.NewRequest("POST", issuer+base+"/register", strings.NewReader(`{"redirect_uris":["https://client.test/callback"],"token_endpoint_auth_method":"none"}`))
		register.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, register)
		if w.Code != http.StatusForbidden || w.Header().Get("Content-Type") != "application/json" || strings.TrimSpace(w.Body.String()) != `{"error":"access_denied"}` {
			t.Error("register denial changed")
		}
		w = request(a, "POST", base+"/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {"client.test"}})
		if w.Code != http.StatusBadRequest || w.Header().Get("Content-Type") != "application/json" || strings.TrimSpace(w.Body.String()) != `{"error":"invalid_grant"}` {
			t.Error("token denial changed")
		}

		link := startWindow(t, a)
		now = now.Add(settings.HandoffLifetime)
		checkRefused(request(a, "POST", link.Path, url.Values{"handoff": {link.Fragment}}), link.Fragment)

		owner, err := a.claim(startWindow(t, a).Fragment)
		if err != nil {
			t.Fatal(err)
		}
		form := url.Values{"request": {detail}, "owner": {owner}}
		checkRefused(request(a, "POST", base+"/owner/signin", form), owner)
		checkRefused(request(a, "POST", base+"/owner/finish", form), owner)
	})
}

func testCopyCode(t *testing.T, body, comparison string) {
	t.Helper()

	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}

	page := struct {
		Elements map[string]string
		Scripts  []string
	}{Elements: make(map[string]string)}
	for element := range doc.Descendants() {
		if element.Type != html.ElementNode {
			continue
		}
		if element.Data == "script" && element.FirstChild != nil {
			page.Scripts = append(page.Scripts, element.FirstChild.Data)
		}
		for _, attr := range element.Attr {
			if attr.Key != "id" {
				continue
			}
			var content strings.Builder
			for child := range element.Descendants() {
				if child.Type == html.TextNode {
					content.WriteString(child.Data)
				}
			}
			page.Elements[attr.Val] = content.String()
		}
	}

	input, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}

	const driver = `
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {setImmediate} from "node:timers/promises";
import {createContext, runInContext} from "node:vm";

const [scenario, comparison] = process.argv.slice(1);
const page = JSON.parse(readFileSync(0, "utf8"));
const elements = new Map(Object.entries(page.Elements).map(([id, textContent]) =>
    [id, Object.assign(new EventTarget(), {textContent})]));
const document = {
    getElementById: id => elements.get(id) ?? null,
    createRange: () => ({selectNodeContents(node) { this.node = node; }}),
};
const ranges = [{node: {textContent: "previous selection"}}];
const selection = {
    removeAllRanges() { ranges.length = 0; },
    addRange(range) { ranges.push(range); },
};
const writes = [];
const navigator = {};
if (scenario !== "Unavailable") {
    navigator.clipboard = {
        async writeText(text) {
            writes.push(text);
            if (scenario === "Rejected") throw new Error("clipboard permission denied");
        }
    };
}

const context = createContext({document, window: {getSelection: () => selection}, navigator});
for (const script of page.Scripts) runInContext(script, context);
elements.get("copy-code").dispatchEvent(new Event("click"));
await setImmediate(); // Let the async click listener finish after writeText settles.

assert.deepEqual(writes, scenario === "Unavailable" ? [] : [comparison]);
const copied = scenario === "Success";
assert.deepEqual(ranges.map(range => range.node.textContent), [copied ? "previous selection" : comparison]);
assert.equal(elements.get("copy-status").textContent, copied ? "Code copied." : "Code selected. Copy it using your browser.");
`
	for _, scenario := range []string{"Success", "Rejected", "Unavailable"} {
		t.Run(scenario, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "node", "--input-type=module", "-e", driver, "--", scenario, comparison)
			cmd.Stdin = bytes.NewReader(input)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("copy button click failed: %v\n%s", err, output)
			}
		})
	}
}
