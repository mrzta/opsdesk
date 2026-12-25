package toast

import "strings"

const maxButtons = 3

// document is the toast XML for a note. All text is cleaned and escaped here.
func document(app App, n Note) string {
	var actions strings.Builder
	buttons := 0
	for _, btn := range n.Buttons {
		text := clean(btn.Text, maxButton)
		if text == "" || buttons == maxButtons {
			continue
		}
		buttons++
		actions.WriteString(`<action activationType="protocol" content="` + escape(text) +
			`" arguments="` + escape(address(app.Scheme, btn.Open)) + `"/>`)
	}

	var b strings.Builder
	b.WriteString(`<toast activationType="protocol" launch="` + escape(address(app.Scheme, n.Open)) + `"`)
	if n.Urgent {
		// Windows ignores "reminder" on a toast without a button.
		if buttons > 0 {
			b.WriteString(` scenario="reminder"`)
		} else {
			b.WriteString(` duration="long"`)
		}
	}
	title := clean(n.Title, maxTitle)
	if title == "" {
		title = clean(app.Name, maxTitle)
	}
	b.WriteString(`><visual><binding template="ToastGeneric"><text>` + escape(title) + `</text>`)
	if body := clean(n.Body, maxBody); body != "" {
		b.WriteString(`<text>` + escape(body) + `</text>`)
	}
	b.WriteString(`</binding></visual>`)
	if buttons > 0 {
		b.WriteString(`<actions>` + actions.String() + `</actions>`)
	}
	if n.Silent {
		b.WriteString(`<audio silent="true"/>`)
	}
	b.WriteString(`</toast>`)
	return b.String()
}
