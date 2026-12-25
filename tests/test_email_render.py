"""HTML alert emails: escaped, with a plain-text twin and real buttons."""

from opsdesk import email_render


def test_render_escapes_and_has_text_and_buttons():
    msg = {
        "key": "machine:unreachable",
        "kind": "alert",
        "title": "<b>worker</b> is unreachable",
        "message": "line one\nline <two>",
        "links": [
            {"label": "Acknowledge", "url": "https://h:8090/act/tok"},
            {"label": "x", "url": "javascript:alert(1)"},
        ],
        "server": "homeserver",
    }
    subject, text, html = email_render.render(msg, now=1797866400)
    assert subject == "<b>worker</b> is unreachable"
    assert "&lt;b&gt;worker&lt;/b&gt;" in html and "<b>worker" not in html and "line &lt;two&gt;" in html
    assert 'href="https://h:8090/act/tok"' in html and "javascript:" not in html  # only http(s) links
    assert "https://h:8090/app/settings/alerts" in html and "<script" not in html.lower()
    assert "Acknowledge: https://h:8090/act/tok" in text and "homeserver" in text
    assert "Resolved" in email_render.render({**msg, "kind": "resolved"})[2]
