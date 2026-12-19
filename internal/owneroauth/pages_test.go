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
		a.start()

		const name = "Reader <em>sample.test</em>\n"
		redirect := "https://client.test/callback?tag=" + strings.Repeat("x", 1700) + "&source=owner"
		id := registerClient(t, a, registration{Name: name, Redirects: []string{redirect}})
		auth := request(a, "GET", "/authorize?"+authorizationQuery(id, redirect).Encode(), nil)
		if auth.Code != http.StatusOK {
			t.Fatal("authorization request failed")
		}
		req := pendingRequest(t, a, id)

		form := url.Values{"request": {req.requestID}}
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
			`action="finish"`, `name="request" value="`+req.requestID+`"`, `name="owner" value="`+req.owner+`"`, "Continue after approval</button>")
		testCopyCode(t, body, req.comparison)
	})

	t.Run("Layout", func(t *testing.T) {
		a := openTest(t, privateDir(t), Defaults())
		a.start()
		id := registerClient(t, a, registration{Redirects: []string{nativeRedirect}})
		w := request(a, "GET", "/authorize?"+authorizationQuery(id, nativeRedirect).Encode(), nil)
		signin := checkPage(t, w, http.StatusOK, true)
		contains(t, signin, `method="post" action="owner/signin"`, `name="request" value="`+pendingRequest(t, a, id).requestID+`"`,
			"document.forms[0].submit()")
	})

	t.Run("Refused", func(t *testing.T) {
		const base = "/croton"
		settings := Defaults()
		settings.BasePath = base
		a := openTest(t, privateDir(t), settings)

		const detail = "private-client.test"
		checkRefused := func(w *httptest.ResponseRecorder, sensitive ...string) {
			t.Helper()
			body := checkPage(t, w, http.StatusForbidden, false, "Sign-in was refused",
				"Run <code>croton-mcp pair</code> in your terminal, then start sign-in again from your MCP client.")
			for _, value := range append(sensitive, detail) {
				if strings.Contains(body, value) {
					t.Fatal("refusal disclosed request details")
				}
			}
		}
		checkRefused(request(a, "GET", base+"/authorize?client_id="+detail, nil))

		register := httptest.NewRequest("POST", issuer+base+"/register", strings.NewReader(`{"redirect_uris":["https://client.test/callback"],"token_endpoint_auth_method":"none"}`))
		register.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, register)
		if w.Code != http.StatusForbidden || w.Header().Get("Content-Type") != "application/json" || strings.TrimSpace(w.Body.String()) != `{"error":"access_denied"}` {
			t.Error("register denial changed")
		}
		w = request(a, "POST", base+"/token", url.Values{"grant_type": {"authorization_code"}})
		if w.Code != http.StatusBadRequest || w.Header().Get("Content-Type") != "application/json" || strings.TrimSpace(w.Body.String()) != `{"error":"invalid_grant"}` {
			t.Error("token denial changed")
		}

		a.start()
		const owner = "owner-proof.test"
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

// TestUploadPreview runs the rendered upload page's script in a Node VM
// against a DOM built from the page, with files, decodes and every network,
// submit and markup API stubbed so that any use of them is seen.
func TestUploadPreview(t *testing.T) {
	w := httptest.NewRecorder()
	renderPage(w, http.StatusOK, uploadPage, pageData{})
	doc, err := html.Parse(w.Body)
	if err != nil {
		t.Fatal(err)
	}

	type node struct {
		Tag      string            `json:"tag,omitempty"`
		Attrs    map[string]string `json:"attrs,omitempty"`
		Text     string            `json:"text,omitempty"`
		Children []node            `json:"children,omitempty"`
	}
	var nonces, scripts []string
	var form *node
	var convert func(*html.Node) node
	convert = func(n *html.Node) node {
		if n.Type == html.TextNode {
			return node{Text: n.Data}
		}
		converted := node{Tag: n.Data, Attrs: make(map[string]string)}
		for _, attr := range n.Attr {
			if strings.HasPrefix(attr.Key, "on") || attr.Key == "style" {
				t.Errorf("<%s> carries the %s attribute", n.Data, attr.Key)
			}
			converted.Attrs[attr.Key] = attr.Val
		}
		if n.Data == "script" || n.Data == "style" {
			nonces = append(nonces, converted.Attrs["nonce"])
			if n.Data == "script" && n.FirstChild != nil {
				scripts = append(scripts, n.FirstChild.Data)
			}
			return converted
		}
		for child := range n.ChildNodes() {
			if child.Type == html.ElementNode || child.Type == html.TextNode {
				converted.Children = append(converted.Children, convert(child))
			}
		}
		return converted
	}
	tree := convert(doc.LastChild)
	var walk func(*node)
	walk = func(n *node) {
		if n.Tag == "form" {
			form = n
		}
		for index := range n.Children {
			walk(&n.Children[index])
		}
	}
	walk(&tree)

	nonce := regexp.MustCompile(`'nonce-([A-Za-z0-9_-]+)'`).FindStringSubmatch(w.Header().Get("Content-Security-Policy"))
	if nonce == nil || len(scripts) != 1 || slices.ContainsFunc(nonces, func(n string) bool { return n != nonce[1] }) {
		t.Fatal("the upload page needs one script, and every script and style must carry the response's CSP nonce")
	}
	input, err := json.Marshal(map[string]any{"tree": tree, "scripts": scripts})
	if err != nil {
		t.Fatal(err)
	}

	const driver = `
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {setImmediate} from "node:timers/promises";
import {createContext, runInContext} from "node:vm";

const [scenario] = process.argv.slice(1);
const page = JSON.parse(readFileSync(0, "utf8"));

// misuse records every network request, submit, markup injection or
// change to the chosen files the script makes.
const misuse = [];
const created = [];
const draws = [];

class Text {
    constructor(data) { this.data = String(data); }
    get textContent() { return this.data; }
}
class Element extends EventTarget {
    constructor(tag, attrs = {}) {
        super();
        this.tagName = tag;
        this.attrs = new Map(Object.entries(attrs));
        this.childNodes = [];
    }
    get children() { return this.childNodes.filter(node => node instanceof Element); }
    get className() { return this.getAttribute("class") ?? ""; }
    set className(value) { this.setAttribute("class", value); }
    get hidden() { return this.attrs.has("hidden"); }
    set hidden(value) { if (value) this.attrs.set("hidden", ""); else this.attrs.delete("hidden"); }
    getAttribute(name) { return this.attrs.get(name) ?? null; }
    setAttribute(name, value) {
        if (/^(on|style$|src$|href$|action$|formaction$|method$|enctype$|disabled$)/.test(name)) misuse.push("setAttribute " + name);
        this.attrs.set(name, String(value));
    }
    removeAttribute(name) { misuse.push("removeAttribute " + name); this.attrs.delete(name); }
    append(...nodes) { for (const node of nodes) this.childNodes.push(typeof node === "string" ? new Text(node) : node); }
    replaceChildren(...nodes) { this.childNodes = []; this.append(...nodes); }
    get textContent() { return this.childNodes.map(node => node.textContent).join(""); }
    set textContent(value) { this.replaceChildren(new Text(value)); }
    set innerHTML(value) { misuse.push("innerHTML"); }
    set outerHTML(value) { misuse.push("outerHTML"); }
    insertAdjacentHTML() { misuse.push("insertAdjacentHTML"); }
    submit() { misuse.push("submit"); }
    requestSubmit() { misuse.push("requestSubmit"); }
    getContext(kind) {
        assert.equal(this.tagName, "canvas");
        return kind === "2d" ? {drawImage: (bitmap, ...box) => draws.push({canvas: this, bitmap, closed: bitmap.closed, box})} : null;
    }
}
const build = node => node.tag === undefined ? new Text(node.text ?? "") :
    Object.assign(new Element(node.tag, node.attrs), {childNodes: (node.children ?? []).map(build)});
const root = build(page.tree);
const descendants = function* (element) {
    for (const child of element.children) {
        yield child;
        yield* descendants(child);
    }
};
const find = (element, match) => descendants(element).find(match) ?? null;
const byId = id => find(root, element => element.getAttribute("id") === id);

const picker = byId("file");
const preview = byId("file-preview");
const announcement = byId("file-status");
const form = find(root, element => element.tagName === "form");
const button = find(form, element => element.tagName === "button");
let chosen = [];
Object.defineProperty(picker, "files", {get: () => chosen, set: () => misuse.push("files assigned")});
const choose = files => {
    chosen = files;
    picker.dispatchEvent(new Event("change"));
};
const file = (name, type, size) => ({name, type, size});
const flush = () => setImmediate();

// Decodes settle only when the test settles them.
const decodes = [];
let pending = 0, mostPending = 0;
const createImageBitmap = file => new Promise((resolve, reject) => {
    mostPending = Math.max(mostPending, ++pending);
    decodes.push({
        file,
        resolve(width, height) {
            pending--;
            const bitmap = {width, height, closed: false, close() { this.closed = true; }};
            resolve(bitmap);
            return bitmap;
        },
        reject() {
            pending--;
            reject(new Error("decode failed"));
        },
    });
});

const request = name => function () { misuse.push(name); };
const document = {
    getElementById: byId,
    createElement(tag) {
        created.push(tag);
        return new Element(tag);
    },
    write: request("document.write"),
};
const context = createContext({
    document, createImageBitmap,
    fetch: request("fetch"), XMLHttpRequest: request("XMLHttpRequest"), WebSocket: request("WebSocket"),
    EventSource: request("EventSource"), Image: request("Image"), FileReader: request("FileReader"),
    URL: {createObjectURL: request("createObjectURL")}, navigator: {sendBeacon: request("sendBeacon")},
});
for (const script of page.scripts) runInContext(script, context);

// rows lists the preview as a reader sees it.
const rows = () => preview.children.map(item => {
    const canvas = find(item, element => element.tagName === "canvas");
    const icon = find(item, element => element.getAttribute("role") === "img");
    return {
        name: find(item, element => element.tagName === "code").textContent,
        details: find(item, element => element.children.length === 0 && / bytes$/.test(element.textContent)).textContent,
        thumbnail: canvas ? "canvas " + canvas.width + "x" + canvas.height : icon ? "icon " + icon.getAttribute("aria-label") + " " + icon.textContent : "none",
    };
});
const submitted = () => {
    const event = new Event("submit", {cancelable: true});
    form.dispatchEvent(event);
    return !event.defaultPrevented;
};

switch (scenario) {
case "Selection": {
    const png = file("photo.png", "image/png", 1200);
    choose([png, file("report.pdf", "application/pdf", 3000), file("notes.txt", "text/plain", 42)]);
    await flush();
    assert.equal(preview.hidden, false);
    assert.equal(announcement.textContent, "3 files selected.");
    assert.deepEqual(decodes.map(decode => decode.file), [png]);
    const bitmap = decodes[0].resolve(400, 200);
    await flush();
    assert.deepEqual(rows(), [
        {name: "photo.png", details: "image/png, 1200 bytes", thumbnail: "canvas 96x48"},
        {name: "report.pdf", details: "application/pdf, 3000 bytes", thumbnail: "icon PDF document PDF"},
        {name: "notes.txt", details: "text/plain, 42 bytes", thumbnail: "none"},
    ]);
    assert.equal(draws.length, 1);
    assert.equal(draws[0].bitmap, bitmap);
    assert.equal(draws[0].closed, false);
    assert.deepEqual(draws[0].box, [0, 0, 96, 48]);
    assert.equal(bitmap.closed, true);
    break;
}
case "Replace": {
    choose([file("a.png", "image/png", 10), file("b.jpg", "image/jpeg", 20)]);
    await flush();
    const c = file("c.webp", "image/webp", 30);
    choose([c, file("d.txt", "text/plain", 40)]);
    await flush();
    assert.deepEqual(rows().map(row => row.name), ["c.webp", "d.txt"]);
    assert.equal(decodes.length, 1, "the next decode waits for the pending one");
    const late = decodes[0].resolve(64, 64);
    await flush();
    assert.equal(late.closed, true);
    assert.equal(draws.length, 0);
    assert.deepEqual(decodes.map(decode => decode.file.name), ["a.png", "c.webp"]);
    decodes[1].resolve(50, 50);
    await flush();
    assert.deepEqual(rows().map(row => row.thumbnail), ["canvas 50x50", "none"]);

    choose([file("e.png", "image/png", 50)]);
    await flush();
    choose([]);
    await flush();
    assert.equal(preview.hidden, true);
    assert.equal(preview.children.length, 0);
    assert.equal(announcement.textContent, "No files selected.");
    const cleared = decodes[2].resolve(10, 10);
    await flush();
    assert.equal(cleared.closed, true);
    assert.equal(preview.children.length, 0);

    // A stale failure still lets the next selection draw.
    choose([file("f.png", "image/png", 60), file("f2.png", "image/png", 65)]);
    await flush();
    choose([file("g.png", "image/png", 70)]);
    decodes[3].reject();
    await flush();
    assert.deepEqual(decodes.slice(3).map(decode => decode.file.name), ["f.png", "g.png"]);
    decodes[4].resolve(20, 10);
    await flush();
    assert.deepEqual(rows(), [{name: "g.png", details: "image/png, 70 bytes", thumbnail: "canvas 20x10"}]);
    assert.equal(draws.length, 2);
    assert.equal(mostPending, 1);
    break;
}
case "Fallback": {
    const markup = "<img src=x onerror=alert(1)><b>.png";
    choose([file(markup, "image/png", 64), file("logo.svg", "image/svg+xml", 80), file("README", "", 12), file("big.png", "image/png", 96 * 1024 + 1)]);
    await flush();
    assert.deepEqual(decodes.map(decode => decode.file.name), [markup]);
    decodes[0].reject();
    await flush();
    assert.deepEqual(rows(), [
        {name: markup, details: "image/png, 64 bytes", thumbnail: "none"},
        {name: "logo.svg", details: "image/svg+xml, 80 bytes", thumbnail: "none"},
        {name: "README", details: "unknown, 12 bytes", thumbnail: "none"},
        {name: "big.png", details: "image/png, 98305 bytes", thumbnail: "none"},
    ]);
    assert.equal(announcement.textContent, "4 files selected.");
    assert.equal(decodes.length, 1);
    assert.ok(submitted());
    assert.equal(button.getAttribute("disabled"), null);
    assert.equal(picker.getAttribute("required"), "");
    break;
}
case "Submit": {
    const files = [file("b.txt", "text/plain", 5), file("a.png", "image/png", 6), file("c.pdf", "application/pdf", 7)];
    choose(files);
    await flush();
    decodes[0].resolve(8, 8);
    await flush();
    assert.ok(submitted());
    assert.equal(picker.files, files);
    assert.deepEqual(picker.files.map(chosen => chosen.name), ["b.txt", "a.png", "c.pdf"]);
    assert.deepEqual(Object.fromEntries(form.attrs), {method: "post", enctype: "multipart/form-data"});
    break;
}
}
assert.deepEqual(misuse, []);
assert.deepEqual([...new Set(created)].sort(), scenario === "Fallback" ? ["code", "div", "li", "span"] : ["canvas", "code", "div", "li", "span"]);
`
	for _, scenario := range []string{"Selection", "Replace", "Fallback", "Submit"} {
		t.Run(scenario, func(t *testing.T) {
			if scenario == "Submit" {
				// The page posts its own multipart form back to its own URL,
				// in this order: picker, preview, polite status, Upload. Without
				// a script the preview stays hidden and empty.
				want := "default-src 'none'; script-src 'nonce-" + nonce[1] + "'; style-src 'nonce-" + nonce[1] + "'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
				if policy := w.Header().Get("Content-Security-Policy"); policy != want {
					t.Fatalf("CSP = %q, want %q", policy, want)
				}
				var fields []string
				for _, child := range form.Children {
					if child.Tag != "" {
						fields = append(fields, child.Tag+"#"+child.Attrs["id"]+"#"+child.Attrs["name"]+"#"+child.Attrs["role"])
					}
				}
				if !slices.Equal(fields, []string{"label###", "input#file#file#", "ol#file-preview##", "p#file-status##status", "button###"}) {
					t.Fatalf("form fields = %q", fields)
				}
				preview := form.Children[slices.IndexFunc(form.Children, func(n node) bool { return n.Attrs["id"] == "file-preview" })]
				if _, hidden := preview.Attrs["hidden"]; !hidden || preview.Children != nil {
					t.Fatal("the preview must start hidden and empty")
				}
			}
			cmd := exec.CommandContext(t.Context(), "node", "--input-type=module", "-e", driver, "--", scenario)
			cmd.Stdin = bytes.NewReader(input)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("upload preview failed: %v\n%s", err, output)
			}
		})
	}
}
