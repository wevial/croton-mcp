package owneroauth

import (
	"html/template"
	"net/http"
	"strconv"
)

type pageData struct {
	review
	Title, Nonce           string
	PairedOwner, FormOwner string // Keep the approval form's proof out of data-owner.
	TailnetApprove         string // private approval URL when the owner opted in
	TailnetOnly            bool   // sign-in can complete without a terminal window
	Reviews                []review
}

const pageHeader = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style nonce="{{.Nonce}}">
:root {
	color-scheme: light;
	--background: #f1f4f1; --card: #fff; --text: #1d2b25; --border: #c9d3cc;
	--accent: #245d44; --on-accent: #fff;
}
@media (prefers-color-scheme: dark) {
	:root {
		color-scheme: dark;
		--background: #141b17; --card: #202a24; --text: #edf4ee; --border: #46554b;
		--accent: #a1dbb8; --on-accent: #14261a;
	}
}
* { box-sizing: border-box; }
body {
	margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 1rem;
	font: 1rem/1.5 system-ui, sans-serif; background: var(--background); color: var(--text);
}
main {
	width: min(100%, 32rem); min-width: 0; padding: clamp(1.25rem, 5vw, 2.5rem);
	background: var(--card); border: 1px solid var(--border); border-radius: 1rem;
}
h1 { font-size: 1.6rem; line-height: 1.2; margin: 0 0 1rem; }
main > :last-child { margin-bottom: 0; }
dt { font-weight: 600; }
dd { margin: .125rem 0 .75rem; }
code { font-family: ui-monospace, monospace; overflow-wrap: anywhere; }
button {
	font: inherit; font-weight: 600; cursor: pointer; border-radius: .5rem; padding: .5rem .9rem;
	color: var(--on-accent); background: var(--accent); border: 1px solid var(--accent);
}
button:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }
.comparison {
	display: flex; align-items: center; flex-wrap: wrap; gap: .75rem; padding: .75rem 1rem;
	background: var(--background); border: 1px solid var(--border); border-radius: .5rem;
}
#comparison-code { font-size: 1.5rem; letter-spacing: .06em; }
#copy-code, .secondary { margin-left: auto; color: var(--accent); background: var(--card); }
label { display: block; font-weight: 600; }
input[name="code"] { font: inherit; margin: .25rem 0 1rem; padding: .4rem; width: 100%; }
[role="status"] { font-size: .9rem; }
</style>
</head>
<body{{with .PairedOwner}} data-owner="{{.}}"{{end}}>
<main>
<h1>{{.Title}}</h1>
`

func page(title, content string) *template.Template {
	return template.Must(template.New(title).Funcs(template.FuncMap{"quote": strconv.QuoteToASCII}).Parse(pageHeader + content + "\n</main></body></html>"))
}

var pairPage = page("Pair Croton", `
<p>Pair this browser to authorize your MCP client.</p>
<form method="post"><input name="handoff" type="hidden"><button>Pair this browser</button></form>
<script nonce="{{.Nonce}}">
document.forms[0].handoff.value = location.hash.slice(1);
history.replaceState(null, "", location.pathname);
</script>`)

var pairedPage = page("Browser paired", `
<p>Start authorization in your MCP client using this browser.</p>
<script nonce="{{.Nonce}}">
localStorage.setItem("croton-owner", document.body.dataset.owner);
</script>`)

var signinPage = page("Sign in to Croton", `
<form method="post" action="owner/signin">
	<input type="hidden" name="request" value="{{.RequestID}}">
	<input type="hidden" name="owner">
</form>
<script nonce="{{.Nonce}}">
const form = document.forms[0];
form.elements.owner.value = localStorage.getItem("croton-owner") || "";
form.submit();
</script>`)

var approvePage = page("Approve Croton client", `
<dl>
	<dt>Self-reported client name</dt><dd><code>{{quote .Name}}</code></dd>
	<dt>Redirect URI</dt><dd><code>{{quote .Redirect}}</code></dd>
</dl>
{{if .TailnetOnly}}<p>Open <code>{{.TailnetApprove}}</code> in a browser on another of your tailnet devices. Check the client and redirect, then enter the comparison code.</p>
{{else}}<p>Run <code>croton-mcp approve</code> in your terminal. Check the client and redirect, then enter the comparison code.</p>
{{with .TailnetApprove}}<p>To approve read access from a browser on your tailnet instead, open <code>{{.}}</code>.</p>
{{end}}{{end}}
<div class="comparison">
	<code id="comparison-code"><strong>{{.Code}}</strong></code>
	<button type="button" id="copy-code">Copy code</button>
</div>
<p role="status" id="copy-status"></p>
<form method="post" action="finish">
	<input type="hidden" name="request" value="{{.RequestID}}">
	<input type="hidden" name="owner" value="{{.FormOwner}}">
	<button>Continue after approval</button>
</form>
<script nonce="{{.Nonce}}">
document.getElementById("copy-code").addEventListener("click", async () => {
	const code = document.getElementById("comparison-code");
	const status = document.getElementById("copy-status");
	try {
		await navigator.clipboard.writeText(code.textContent);
		status.textContent = "Code copied.";
	} catch {
		const range = document.createRange();
		range.selectNodeContents(code);
		const selection = window.getSelection();
		selection.removeAllRanges();
		selection.addRange(range);
		status.textContent = "Code selected. Copy it using your browser.";
	}
});
</script>`)

var privateApprovePage = page("Approve read access", `
{{range .Reviews}}<dl>
	<dt>Self-reported client name</dt><dd><code>{{quote .Name}}</code></dd>
	<dt>Client ID</dt><dd><code>{{quote .Client}}</code></dd>
	<dt>Redirect URI</dt><dd><code>{{quote .Redirect}}</code></dd>
	<dt>Resource</dt><dd><code>{{quote .Resource}}</code></dd>
	<dt>Requested scopes</dt><dd><code>{{.Scopes}}</code></dd>
</dl>
<form method="post">
	<input type="hidden" name="request" value="{{.RequestID}}">
	<label for="code-{{.RequestID}}">Comparison code shown in the browser that started sign-in</label>
	<input id="code-{{.RequestID}}" name="code" autocomplete="off" required>
	<button name="decision" value="approve">Approve read access</button>
	<button class="secondary" name="decision" value="deny" formnovalidate>Deny</button>
</form>
{{end}}`)

var privateApprovedPage = page("Read access approved", `
<p>Return to the browser that started sign-in and select <strong>Continue after approval</strong>.</p>`)

var privateDeniedPage = page("Request denied", `
{{if .TailnetOnly}}<p>The request is closed. Start sign-in again from your MCP client to retry.</p>
{{else}}<p>The pairing window is closed. Run <code>croton-mcp pair</code> in your terminal to start again.</p>
{{end}}`)

var refusedPage = page("Sign-in was refused", `
<p>If a terminal approval is pending, it blocks new pairing. Wait for its code to expire before retrying.</p>
<p>Run <code>croton-mcp pair</code> again in your terminal and open the new link.</p>
{{if .TailnetOnly}}<p>With tailnet approval and no terminal window open, you can instead start sign-in again from your MCP client in any browser. While a terminal window is open, start sign-in again in the browser you paired with it.</p>
{{end}}`)

func renderPage(w http.ResponseWriter, status int, tmpl *template.Template, data pageData) {
	data.Title = tmpl.Name()
	data.Nonce = secret()
	source := "'nonce-" + data.Nonce + "'"
	policy := "default-src 'none'; script-src " + source + "; style-src " + source + "; frame-ancestors 'none'; base-uri 'none'"
	// The approval form posts to /owner/finish, which redirects to the client's origin.
	if tmpl != approvePage {
		policy += "; form-action 'self'"
	}

	w.Header().Set("Content-Security-Policy", policy)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = tmpl.Execute(w, data)
}
