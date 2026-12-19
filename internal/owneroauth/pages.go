package owneroauth

import (
	"html/template"
	"net/http"
	"strconv"
)

type pageData struct {
	review
	Title, Nonce   string
	FormOwner      string // the approval form's finish proof
	TailnetApprove string // private approval URL when the owner opted in
	TailnetOnly    bool   // sign-in can complete without a terminal window
	Reviews        []review
	Upload         DraftUpload // the files the upload page kept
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
input[name="code"], input[type="file"] { font: inherit; margin: .25rem 0 1rem; padding: .4rem; width: 100%; }
.handle { user-select: all; }
.files { padding-left: 1.25rem; }
.preview { margin: 0 0 1rem; overflow-wrap: anywhere; }
.preview li + li { margin-top: .5rem; }
.preview-row { display: flex; align-items: center; gap: .75rem; }
.preview-row > :last-child { min-width: 0; }
.preview code { display: block; }
.thumb {
	flex: none; display: grid; place-items: center; width: 3rem; height: 3rem; font-size: .75rem; font-weight: 600;
	background: var(--background); border: 1px solid var(--border); border-radius: .25rem;
}
.thumb canvas { display: block; max-width: 100%; max-height: 100%; }
[role="status"] { font-size: .9rem; }
</style>
</head>
<body>
<main>
<h1>{{.Title}}</h1>
`

func page(title, content string) *template.Template {
	return template.Must(template.New(title).Funcs(template.FuncMap{"quote": strconv.QuoteToASCII}).Parse(pageHeader + content + "\n</main></body></html>"))
}

var signinPage = page("Sign in to Croton", `
<form method="post" action="owner/signin">
	<input type="hidden" name="request" value="{{.RequestID}}">
</form>
<script nonce="{{.Nonce}}">
document.forms[0].submit();
</script>`)

var approvePage = page("Approve Croton client", `
<dl>
	<dt>Self-reported client name</dt><dd><code>{{quote .Name}}</code></dd>
	<dt>Redirect URI</dt><dd><code>{{quote .Redirect}}</code></dd>
</dl>
{{if .TailnetOnly}}<p>Open <code>{{.TailnetApprove}}</code> in a browser on another of your tailnet devices. Check the client and redirect, then enter the comparison code.</p>
{{else}}<p>Run <code>croton-mcp approve</code> in your terminal. Check the client and redirect, then enter this comparison code.</p>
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

var uploadPage = page("Share files with one draft", `
<p>Choose one to ten nonempty files totaling at most 18,000,000 bytes, each named with letters, digits, dots, hyphens and underscores. Croton keeps them in memory only, for one MCP client you authorized to save in one new draft, in the order the next page lists them.</p>
<p>The complete encoded draft, including its body, headers and attachments, may be at most 24,000,000 bytes. Files within the upload limit may still exceed the draft limit when encoded.</p>
<form method="post" enctype="multipart/form-data">
	<label for="file">Files to attach</label>
	<input id="file" name="file" type="file" multiple required>
	<ol class="files preview" id="file-preview" hidden></ol>
	<p role="status" id="file-status"></p>
	<button>Upload</button>
</form>
<script nonce="{{.Nonce}}">
// The preview reads the chosen files in this browser only, shows every name
// as text and decodes one thumbnail at a time.
const picker = document.getElementById("file");
const preview = document.getElementById("file-preview");
const announcement = document.getElementById("file-status");
const drawable = ["image/png", "image/jpeg", "image/webp"];
const thumbnail = 96;
let selection = 0;
let decoding = Promise.resolve();

function show() {
	const current = ++selection;
	const files = Array.from(picker.files);
	const images = [];
	preview.replaceChildren(...files.map(file => {
		const thumb = document.createElement("span");
		thumb.className = "thumb";
		if (file.type === "application/pdf") {
			thumb.setAttribute("role", "img");
			thumb.setAttribute("aria-label", "PDF document");
			thumb.textContent = "PDF";
		} else if (drawable.includes(file.type) && file.size <= 96 * 1024) {
			images.push([file, thumb]);
		}
		const name = document.createElement("code");
		name.textContent = file.name;
		const details = document.createElement("span");
		details.textContent = (file.type || "unknown") + ", " + file.size + " bytes";
		const meta = document.createElement("span");
		meta.append(name, details);
		const row = document.createElement("div");
		row.className = "preview-row";
		row.append(thumb, meta);
		const item = document.createElement("li");
		item.append(row);
		return item;
	}));
	preview.hidden = files.length === 0;
	announcement.textContent = files.length === 0 ? "No files selected." : files.length === 1 ? "1 file selected." : files.length + " files selected.";
	decoding = decoding.then(() => draw(current, images));
}

// draw never rejects, so a later selection still gets its turn.
async function draw(current, images) {
	for (const [file, thumb] of images) {
		if (current !== selection) return;
		try {
			const bitmap = await createImageBitmap(file);
			try {
				if (current !== selection) return;
				const scale = Math.min(1, thumbnail / bitmap.width, thumbnail / bitmap.height);
				const canvas = document.createElement("canvas");
				canvas.width = Math.max(1, Math.round(bitmap.width * scale));
				canvas.height = Math.max(1, Math.round(bitmap.height * scale));
				canvas.setAttribute("aria-hidden", "true");
				canvas.getContext("2d").drawImage(bitmap, 0, 0, canvas.width, canvas.height);
				thumb.replaceChildren(canvas);
			} finally {
				bitmap.close();
			}
		} catch {
			// A file the browser cannot draw keeps its name, type and size.
		}
	}
}

picker.addEventListener("change", show);
</script>`)

var uploadedPage = page("Files ready for one draft", `
<ol class="files">
{{range .Upload.Files}}	<li><dl>
		<dt>Filename</dt><dd><code>{{.Filename}}</code></dd>
		<dt>Decoded size</dt><dd><code>{{.DecodedSize}} bytes</code></dd>
		<dt>SHA-256</dt><dd><code>{{.SHA256}}</code></dd>
	</dl></li>
{{end}}</ol>
<dl>
	<dt>Expires</dt><dd><code>{{.Upload.Expires.UTC.Format "2006-01-02 15:04:05 UTC"}}</code></dd>
	<dt>Upload ID</dt><dd><code class="handle">{{.Upload.ID}}</code></dd>
</dl>
<p>Give this upload ID to your MCP client yourself, with the exact draft you approve. Sharing it permits one client you authorized to save these files, in this order, in one new draft, once. It does not permit sending that draft.</p>
<p>Croton forgets the files when a draft uses them, when they expire, when Bridge disconnects or when Croton restarts. Until then, no other files can be uploaded.</p>`)

var uploadRefusedPage = page("Upload refused", `
<p>Croton kept no file. It takes one to ten files of up to 18,000,000 bytes together at a time, from your own tailnet device, and only while mail writes are on. If files are already waiting, use them in a draft or let them expire, then try again.</p>`)

var refusedPage = page("Sign-in was refused", `
<p>Run <code>croton-mcp pair</code> in your terminal, then start sign-in again from your MCP client.</p>
{{if .TailnetOnly}}<p>With tailnet approval and no terminal window open, you can instead start sign-in again from your MCP client without running <code>croton-mcp pair</code>.</p>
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
