package bridge_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/wevial/croton-mcp/bridge"
)

// htmlLinks normalizes a synthetic message whose only body is html, decoding
// at most limit bytes of it, or the default when limit is zero.
func htmlLinks(t *testing.T, body string, limit int) bridge.NormalizedMessage {
	t.Helper()

	message, err := bridge.NormalizeMessage(strings.NewReader("Subject: Links\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"+body), bridge.NormalizeOptions{Limits: bridge.NormalizeLimits{MaxDecodedTextBytes: limit}})
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	return message
}

func TestLinkHosts(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("a", 63) + "."
	tooLong := strings.Repeat(long, 4) + "example"
	host253 := strings.Repeat(long, 3) + strings.Repeat("b", 61)

	for _, tc := range []struct {
		name   string
		body   string
		want   []bridge.LinkHost
		status bridge.LinkStatus
	}{
		{
			name:   "nested caption beside the literal host only",
			body:   `<p>Pay <a href="https://Other.example:443/a?token=x#y"><span><b>bank.example</b></span></a> today</p>`,
			want:   []bridge.LinkHost{{Caption: "bank.example", Host: "other.example"}},
			status: bridge.LinkStatusComplete,
		},
		{
			name: "hidden containers skipped",
			body: `<html><head><title>t</title><template><a href="https://head.example/">h</a></template></head><body>` +
				`<script>var a = '<a href="https://script.example/">s</a>'</script><style>a{}</style>` +
				`<noscript><a href="https://noscript.example/">n</a></noscript><template><a href="https://template.example/">t</a></template>` +
				`<a href="https://kept.example/">Kept</a></body></html>`,
			want:   []bridge.LinkHost{{Caption: "Kept", Host: "kept.example"}},
			status: bridge.LinkStatusComplete,
		},
		{
			name:   "first href wins",
			body:   `<a href="https://bank.example/" href="https://other.example/">bank.example</a>`,
			want:   []bridge.LinkHost{{Caption: "bank.example", Host: "bank.example"}},
			status: bridge.LinkStatusComplete,
		},
		{
			name: "unsupported destinations are not links",
			body: `<a>none</a><a href="mailto:reader@croton.test">mail</a><a href="/relative">rel</a><a href="#top">top</a><a href="javascript:void(0)">js</a><a href="page?x=a:b">query</a><area href="https://area.example/">` +
				`<a href="http` + "\u017f" + `://bank.example/">long s</a>`,
			status: bridge.LinkStatusComplete,
		},
		{
			name: "accepted forms",
			body: `<a href="HTTP://Bank.Example">Upper</a><a href=" https://spaced.example/ ">Spaced</a><a href="https://port.example:/x">Empty port</a>` +
				`<a href="https://xn--bnk-sna.example/">Puny</a><a href="https://bank&#46;example/">Entity</a><a href="https://` + host253 + `/">Max</a>`,
			want: []bridge.LinkHost{
				{Caption: "Upper", Host: "bank.example"},
				{Caption: "Spaced", Host: "spaced.example"},
				{Caption: "Empty port", Host: "port.example"},
				{Caption: "Puny", Host: "xn--bnk-sna.example"},
				{Caption: "Entity", Host: "bank.example"},
				{Caption: "Max", Host: host253},
			},
			status: bridge.LinkStatusComplete,
		},
		{
			name: "captions projected",
			body: `<a href="https://a.example/"><img src="cid:logo"></a>` +
				`<a href="https://b.example/">  View` + "\r\n\t" + `  order  </a>` +
				`<a href="https://c.example/">https://bank.example/login</a>` +
				`<a href="https://d.example/">bank.example/login</a>` +
				`<a href="https://e.example/">Log in!</a>` +
				`<a href="https://f.example/">bank<span>.</span>example</a>` +
				`<a href="https://g.example/">` + strings.Repeat("w", 80) + `</a>` +
				`<a href="https://h.example/">` + strings.Repeat("w", 81) + `</a>` +
				`<a href="https://i.example/">Zoë's re-order</a>` +
				`<a href="https://j.example/">bank.example` + "\u202e" + `</a>`,
			want: []bridge.LinkHost{
				{Host: "a.example"},
				{Caption: "View order", Host: "b.example"},
				{Host: "c.example"},
				{Host: "d.example"},
				{Host: "e.example"},
				{Host: "f.example"},
				{Caption: strings.Repeat("w", 80), Host: "g.example"},
				{Host: "h.example"},
				{Caption: "Zoë's re-order", Host: "i.example"},
				{Host: "j.example"},
			},
			status: bridge.LinkStatusPartial,
		},
		{
			name:   "empty captions drop nothing",
			body:   `<a href="https://a.example/"><img src="cid:logo"></a><a href="https://b.example/">  </a>`,
			want:   []bridge.LinkHost{{Host: "a.example"}, {Host: "b.example"}},
			status: bridge.LinkStatusComplete,
		},
		{
			name:   "separate or non-ASCII captions never pass as a host",
			body:   `<a href="https://k.example/">login<br>bank.example</a><a href="https://l.example/">ban` + "\u212a" + `.example</a>`,
			want:   []bridge.LinkHost{{Host: "k.example"}, {Host: "l.example"}},
			status: bridge.LinkStatusPartial,
		},
		{
			name: "anchor inside anchor keeps both rows",
			body: `<a href="https://outer.example/">Outer<table><tr><td><a href="https://inner.example/">Inner</a></td></tr></table></a>`,
			want: []bridge.LinkHost{
				{Caption: "Outer Inner", Host: "outer.example"},
				{Caption: "Inner", Host: "inner.example"},
			},
			status: bridge.LinkStatusComplete,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			message := htmlLinks(t, tc.body, 0)
			if !slices.Equal(message.Links, tc.want) || message.LinkStatus != tc.status {
				t.Fatalf("links = %+v %q, want %+v %q", message.Links, message.LinkStatus, tc.want, tc.status)
			}
		})
	}

	t.Run("ambiguous destinations skipped as partial", func(t *testing.T) {
		t.Parallel()

		for _, href := range []string{
			"https://user@bank.example/",
			"https://bank%2Eexample/",
			`https://bank.example\@other.example/`,
			`https:\\bank.example/`,
			"https://bank.exa&#9;mple/",
			"https://bank.example/&#10;",
			"\x01https://bank.example/",
			"https://bank.example/a\u0085b",
			"https://bank.example/\u009b",
			"//bank.example/",
			"https:bank.example",
			"https:///bank.example",
			"https://192.0.2.1/",
			"https://bank.0x7f/",
			"https://[2001:db8::1]/",
			"https://bänk.example/",
			"https://ban\u212a.example/",
			"https://bank.example./",
			"https://bank..example/",
			"https://-bank.example/",
			"https://bank_example.test/",
			"https://bank.example:99999/",
			"https://bank.example:+1/",
			"https://bank.example:x/",
			"https://:443/",
			"https://" + tooLong + "/",
		} {
			message := htmlLinks(t, `<a href="`+href+`">bank.example</a><a href="https://after.example/">After</a>`, 0)
			want := []bridge.LinkHost{{Caption: "After", Host: "after.example"}}
			if !slices.Equal(message.Links, want) || message.LinkStatus != bridge.LinkStatusPartial {
				t.Errorf("href %q links = %+v %q", href, message.Links, message.LinkStatus)
			}
		}

	})

	t.Run("ten ordered rows", func(t *testing.T) {
		t.Parallel()

		var body strings.Builder
		var want []bridge.LinkHost
		for index := range 12 {
			fmt.Fprintf(&body, `<p><a href="https://row%d.example/">Row %d</a></p>`, index, index)
			if index < 10 {
				want = append(want, bridge.LinkHost{Caption: fmt.Sprintf("Row %d", index), Host: fmt.Sprintf("row%d.example", index)})
			}
		}
		message := htmlLinks(t, body.String(), 0)
		if !slices.Equal(message.Links, want) || message.LinkStatus != bridge.LinkStatusPartial {
			t.Fatalf("rows = %+v %q", message.Links, message.LinkStatus)
		}

		message = htmlLinks(t, strings.Join(strings.SplitAfter(body.String(), "</p>")[:10], ""), 0)
		if !slices.Equal(message.Links, want) || message.LinkStatus != bridge.LinkStatusComplete {
			t.Fatalf("ten rows = %+v %q", message.Links, message.LinkStatus)
		}
	})

	t.Run("cut anchors never parsed", func(t *testing.T) {
		t.Parallel()

		first := `<p><a href="https://first.example/">First</a></p>`
		for _, tc := range []struct {
			name string
			tail string
			cut  string
			want []bridge.LinkHost
		}{
			{"caption", `<a href="https://cut.example/">bank.example</a>`, "bank.ex", nil},
			{"end tag", `<a href="https://cut.example/">bank.example</a>`, "bank.example</", nil},
			{"href", `<a href="https://cut.example/path">bank.example</a>`, "cut.exa", nil},
			{"empty anchor", `<a href="https://cut.example/">bank.example</a>`, `cut.example/">`, nil},
			{"table", `<a href="https://outer.example/">Outer<table><tr><td><a href="https://inner.example/">bank.example</a></td></tr></table></a>`, "bank.ex", nil},
			{"foster parented", `<table><tr><td>cell</td></tr><a href="https://cut.example/">bank.example</a></table>`, "bank.ex", nil},
			{"comment", `<a href="https://cut.example/">bank<!-- note -->.example</a>`, "<!-- no", nil},
			{"comment with closing brackets", `<template></template><a href="https://cut.example/">bank.example<!-- >>>> -->.attacker.test</a>`, "<!-- >>", nil},
			{"doctype", `<a href="https://cut.example/">bank.example<!DOCTYPE html>.attacker.test</a>`, "<!DOCTYPE ht", nil},
			{"cdata", `<a href="https://cut.example/">bank.example<svg><![CDATA[ > ]]></svg>.attacker.test</a>`, "<![CDATA[ >", nil},
			{"cdata then text", `<a href="https://cut.example/">bank<svg><![CDATA[ > more text ]]></svg>.example</a>`, "more text", nil},
			{"raw text", `<a href="https://cut.example/">bank<textarea>x</textarea></a>`, "<textarea>", nil},
			{"after close", `<a href="https://closed.example/">Closed</a> trailing text`, "trailing", []bridge.LinkHost{{Caption: "Closed", Host: "closed.example"}}},
		} {
			body := first + tc.tail
			limit := strings.Index(body, tc.cut) + len(tc.cut)
			message := htmlLinks(t, body, limit)
			want := append([]bridge.LinkHost{{Caption: "First", Host: "first.example"}}, tc.want...)
			if !message.Truncation.Text || !slices.Equal(message.Links, want) || message.LinkStatus != bridge.LinkStatusPartial {
				t.Errorf("%s: links = %+v %q, truncation %+v", tc.name, message.Links, message.LinkStatus, message.Truncation)
			}
			if complete := htmlLinks(t, body, 0); len(complete.Links) < 2 {
				t.Errorf("%s: uncut links = %+v %q", tc.name, complete.Links, complete.LinkStatus)
			}
		}
	})

	t.Run("only the selected leaf's cut counts", func(t *testing.T) {
		t.Parallel()

		raw := "Subject: Two\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\n<a href=\"https://first.example/\">First</a>\r\n" +
			"--b\r\nContent-Type: text/html\r\n\r\n" + strings.Repeat("x", 200) + "\r\n--b--\r\n"
		message, err := bridge.NormalizeMessage(strings.NewReader(raw), bridge.NormalizeOptions{Limits: bridge.NormalizeLimits{MaxDecodedTextBytes: 100}})
		want := []bridge.LinkHost{{Caption: "First", Host: "first.example"}}
		if err != nil || !message.Truncation.Text || !slices.Equal(message.Links, want) || message.LinkStatus != bridge.LinkStatusComplete {
			t.Fatalf("links = %+v %q, truncation %+v, %v", message.Links, message.LinkStatus, message.Truncation, err)
		}
	})

	t.Run("uninspected bodies unavailable", func(t *testing.T) {
		t.Parallel()

		for name, raw := range map[string]string{
			"plain first": "Subject: Alt\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nSee bank.example\r\n--b\r\nContent-Type: text/html\r\n\r\n<a href=\"https://other.example/\">bank.example</a>\r\n--b--\r\n",
			"no body":     "Subject: File\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=a.bin\r\n\r\nAAAA\r\n--b--\r\n",
		} {
			message, err := bridge.NormalizeMessage(strings.NewReader(raw), bridge.NormalizeOptions{})
			if err != nil || message.Links != nil || message.LinkStatus != bridge.LinkStatusUnavailable {
				t.Errorf("%s: links = %+v %q, %v", name, message.Links, message.LinkStatus, err)
			}
		}
	})
}
