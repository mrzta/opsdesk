"""The demo's pretend shell for terminals: a prompt and a few canned answers. Runs nothing."""

import sys

name = sys.argv[1] if len(sys.argv) > 1 else "server"
SAY = {
    "uptime": " 12:00:01 up 19 days,  3:12,  1 user,  load average: 0.21, 0.18, 0.12",
    "whoami": "root",
    "hostname": name,
    "ls": "\x1b[1;34mbackups\x1b[0m  \x1b[1;34mstacks\x1b[0m  notes.txt",
    "colors": "\x1b[38;2;255;140;0mtrue colour\x1b[0m \x1b[32mgreen\x1b[0m \x1b[7mreverse\x1b[0m",
}
print("Demo shell on %s. Nothing typed here runs. Try: %s, exit" % (name, ", ".join(SAY)))
while True:
    try:
        line = input("\x1b[1;32mroot@%s\x1b[0m:~# " % name).strip()
    except EOFError, KeyboardInterrupt:
        break
    if line in ("exit", "logout"):
        break
    if line:
        print(SAY.get(line, "%s: not part of the demo" % line.split()[0]))
