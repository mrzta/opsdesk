# ruff: noqa: E501 - the email template keeps each tag with its inline style on one line
"""Alert emails as HTML, with the plain-text version beside it (stdlib only).

`render(msg)` returns (subject, text, html) for one alert message, the dict every sender gets:
{key, kind: "alert"|"resolved", title, message, links?: [{label, url}], server?}.
The HTML is built for mail clients, not browsers: one 600 px table, inline styles only, no
images, no web fonts, no script. Buttons are table cells, so Outlook draws them. Every value
from the message is escaped. Links are the message's own signed one-tap links; the footer
links back to OpsDesk's Alerts settings on the same origin.
"""

import datetime
import html
import socket
from urllib.parse import urlsplit

ACCENT = "#0058c2"
INK = "#101418"
SOFT = "#5a6570"
LINE = "#e2e6ea"
BG = "#f2f2f7"

TONES = {  # (chip label, chip text colour, chip background, top border)
    "alert": ("Alert", "#9b1c13", "#fde7e5", "#d92d20"),
    "resolved": ("Resolved", "#0e5e36", "#e3f5ea", "#12a150"),
    "info": ("Info", "#0a4796", "#e6effb", ACCENT),
    "test": ("Test", "#0a4796", "#e6effb", ACCENT),
}

FONT = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"


def _esc(v):
    return html.escape(str(v or ""), quote=True)


def _tone(msg):
    if msg.get("key") == "test":
        return "test"
    if msg.get("kind") == "info":
        return "info"
    return "resolved" if msg.get("kind") == "resolved" else "alert"


def _links(msg):
    """The message's buttons, first one primary."""
    out = []
    seen = set()
    for lk in msg.get("links") or []:
        url = str(lk.get("url") or "")
        if url and url not in seen and urlsplit(url).scheme in ("http", "https"):
            out.append({"label": str(lk.get("label") or "Open"), "url": url})
            seen.add(url)
    return out


def _origin(links):
    for lk in links:
        p = urlsplit(lk["url"])
        if p.scheme in ("http", "https") and p.netloc:
            return "%s://%s" % (p.scheme, p.netloc)
    return ""


def _button(label, url, primary):
    bg, fg, border = (ACCENT, "#ffffff", ACCENT) if primary else ("#ffffff", ACCENT, "#c9d6e8")
    return (
        '<td style="padding:0 8px 8px 0;">'
        '<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>'
        f'<td bgcolor="{bg}" style="border-radius:8px;border:1px solid {border};">'
        f'<a href="{_esc(url)}" target="_blank" style="display:inline-block;padding:11px 20px;'
        f"font-family:{FONT};font-size:15px;font-weight:600;line-height:18px;color:{fg};"
        f'text-decoration:none;border-radius:8px;">{_esc(label)}</a>'
        "</td></tr></table></td>"
    )


def _paragraphs(text):
    parts = [p.strip() for p in str(text or "").split("\n\n") if p.strip()]
    return "".join(
        f'<p style="margin:0 0 12px;font-family:{FONT};font-size:15px;line-height:23px;color:{INK};">'
        + "<br>".join(_esc(line) for line in p.split("\n"))
        + "</p>"
        for p in parts
    )


def render(msg, now=None, server=None):
    """(subject, text, html) for one alert message."""
    tone = _tone(msg)
    chip, chip_fg, chip_bg, top = TONES[tone]
    title = str(msg.get("title") or "OpsDesk alert")
    body = str(msg.get("message") or "")
    server = str(server or msg.get("server") or socket.gethostname())
    when = datetime.datetime.fromtimestamp(now) if now else datetime.datetime.now()
    when_s = when.strftime("%a %d %b %Y, %H:%M")
    links = _links(msg)
    origin = _origin(links)

    text = "%s\n\n%s" % (title, body)
    for lk in links:
        text += "\n\n%s: %s" % (lk["label"], lk["url"])
    text += "\n\n-- \nOpsDesk on %s · %s" % (server, when_s)
    if origin:
        text += "\nAlert settings: %s/app/settings/alerts" % origin

    buttons = ""
    if links:
        cells = "".join(_button(lk["label"], lk["url"], i == 0) for i, lk in enumerate(links))
        buttons = (
            '<table role="presentation" cellpadding="0" cellspacing="0" border="0" '
            f'style="margin:8px 0 4px;"><tr>{cells}</tr></table>'
        )
    open_link = (
        f'<a href="{_esc(origin)}/app" style="color:{ACCENT};text-decoration:none;">Open OpsDesk</a>'
        f' &nbsp;·&nbsp; <a href="{_esc(origin)}/app/settings/alerts" '
        f'style="color:{ACCENT};text-decoration:none;">Alert settings</a>'
        if origin
        else ""
    )
    preheader = _esc(body.replace("\n", " ")[:140])

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<meta name="supported-color-schemes" content="light">
<title>{_esc(title)}</title>
</head>
<body style="margin:0;padding:0;background:{BG};">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;color:{BG};">{preheader}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="{BG}" style="background:{BG};">
<tr><td align="center" style="padding:28px 12px;">
  <table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0" style="width:100%;max-width:600px;">
    <tr><td style="padding:0 4px 14px;">
      <table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>
        <td width="22" height="22" bgcolor="{ACCENT}" style="width:22px;height:22px;border-radius:6px;"></td>
        <td style="padding-left:9px;font-family:{FONT};font-size:16px;font-weight:700;color:{INK};">OpsDesk</td>
        <td style="padding-left:8px;font-family:{FONT};font-size:14px;color:{SOFT};">{_esc(server)}</td>
      </tr></table>
    </td></tr>
    <tr><td bgcolor="#ffffff" style="background:#ffffff;border:1px solid {LINE};border-top:4px solid {top};border-radius:12px;padding:26px 28px 22px;">
      <table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>
        <td bgcolor="{chip_bg}" style="background:{chip_bg};border-radius:999px;padding:4px 11px;font-family:{FONT};font-size:12px;font-weight:700;color:{chip_fg};">{chip}</td>
      </tr></table>
      <h1 style="margin:14px 0 12px;font-family:{FONT};font-size:22px;line-height:28px;font-weight:700;color:{INK};">{_esc(title)}</h1>
      {_paragraphs(body)}
      {buttons}
      <p style="margin:14px 0 0;padding-top:14px;border-top:1px solid {LINE};font-family:{FONT};font-size:13px;line-height:19px;color:{SOFT};">{_esc(server)} &nbsp;·&nbsp; {_esc(when_s)}</p>
    </td></tr>
    <tr><td style="padding:16px 4px 0;font-family:{FONT};font-size:12px;line-height:18px;color:{SOFT};">
      You get this because email alerts are on in OpsDesk.{(" " + open_link) if open_link else ""}
    </td></tr>
  </table>
</td></tr>
</table>
</body>
</html>"""
    return title, text, html_doc
