# The VPN inside the Windows app

One app instead of two: the tray app also runs the VPN tunnel. It uses WireGuard through WireGuard's
own Windows library and signed driver; no cryptography is written here. "WireGuard" is a registered
trademark of Jason A. Donenfeld; this app only *uses* it and is not named after it.

## Parts, and who may do what

| Part | Runs as | May do | May not do |
|---|---|---|---|
| Tray app (Program Files) | the signed-in user | menu, terminal, files, talk to the server, ask the service for things | touch the driver, read the private key |
| VPN service (own small .exe, Program Files) | Windows (LocalSystem) | tunnel up, down, status, apply settings, make a key; search and install only the Windows update ids the tray sends, in a worker child of its own file | run commands it is given, run anything but its own signed, newer installer, install a driver or feature update not named, restart the PC, talk to OpsDesk beyond one "are you there" connection |
| Installer (.msi, one admin question) | administrator, while it runs | put the files into Program Files, register or remove the service | stay running |
| Server | the person's own server | hold the public key, offer settings as fields | see the private key, send commands or scripts, rename the app |

- **Pipe** between tray and service: this PC only; the Windows user who installed it, and
  administrators. One request per connection, at most 64 KiB, a fixed list of operations, unknown
  fields refused. There is no field for a web address, script or command. The Windows update message carries
  update ids only: the service searches Windows Update itself, takes only ids that are really waiting and never
  restarts the PC.
- **The app's own update** is one message: the path of a downloaded `.msi`, its version and signature. The
  service copies the file into its own administrators-only folder and checks signature and version on that
  copy, then a second copy of its program runs `msiexec /i /qn` on it, so that the service can be replaced.
- **Windows Update never runs inside the VPN service or the tray app.** The service starts its own
  program file again with the fixed argument `--updates-worker` (no shell, no window, below-normal
  priority, in a job object that ends it with the service). Search, download and install happen in that
  child; they talk in small JSON lines over stdin/stdout: the ids once in, then progress lines and one
  result, at most 64 KiB per line, unknown fields refused, 4 hours for the whole run and 30 minutes
  without a progress line while searching. If the child ends without a result the run is simply failed
  in plain words; a COM fault cannot take the tunnel, the firewall rules or the tray icon with it. The
  worker refuses to run unless it is LocalSystem with a pipe on stdin and does nothing else. The tray
  reads Windows Update the same way, in a `--updates-read` child of itself. Each chosen update is
  handled on its own: one failed update does not stop the rest, a partly failed run says "2 of 3
  installed; KB... failed: ...", and Windows' "succeeded with errors" is a done run with a warning, not
  a failure. EULA is accepted only for the chosen updates and only when it is not already accepted.
  Every COM step is logged with its code, without personal data.
- **Private key**: made by the service, kept in `Program Files\<folder>\data` (Windows and administrators
  only), never logged, never sent over the pipe or the network.
- **Settings** are fields (addresses, DNS, MTU, server key, endpoint, ranges, keepalive), each checked
  by the service. Traffic ranges and DNS servers wider than what was agreed at connect time need a yes from
  the person first. The service's log stops at 512 KB.
- **Honest limit**: the first installation runs the `.msi` that was downloaded, from the user's
  folder. Whoever can already change files as that user can swap it before the question. A code-signing
  certificate closes this; there is none yet.

## Getting a new key without losing the connection

The key is swapped in two steps on the server. *Prepare*: the server adds the new public key beside the old
one, with a temporary VPN address. *Confirm*: a request that arrives **from that temporary address** proves
the new tunnel works; only then the device's own address moves to the new key and the old key ends.
A prepared key that is not confirmed ends by itself after 10 minutes.

## States of the switch-over

Written to disk before each step, so a restart always knows where it was. "Old" is the tunnel of the official
WireGuard app for the same server (or this app's own previous key). Only that one tunnel is touched.

| State | What happens | If it fails, or the PC restarts here |
|---|---|---|
| idle | nothing changed | old tunnel keeps running |
| prepared | new key and settings stored, old tunnel still running | forgotten; old tunnel never stopped; server drops the key in 10 min |
| testing | old stopped, new started, up to 30 s for the server to answer **through** the new tunnel | new stopped, old started again |
| confirming | server is asked to confirm | the answer may have been lost, so: undecided |
| undecided | tries the new key with the final address and the old tunnel in turn until one answers | keeps trying after every restart; the one that answers wins |
| active | old tunnel no longer starts with Windows (retried until it works) | new tunnel comes up at start; server and settings changes roll back by themselves |
| restoring | old tunnel is being started again | tried again until it runs |

The official app is never uninstalled. After "active" the app advises one restart first, and then opens Windows'
list of installed apps when the person presses "Remove WireGuard".

One window shows all of this (`internal/ui/setupflow.go` holds its pages, words and buttons,
`internal/ui/takeover.go` the order of the work). It says what goes through the VPN before the one yes. It asks
again only when the server then sends more than was shown, or more than the service has on record. Cancel works
until the confirmation is sent. After that the server may already have ended the old key, so the app lets
"confirming" and "undecided" finish instead of going back. After a failure it asks the server through the old
connection, and says that it is back only when that is answered.

## Everyday running

- Starts with Windows, before sign-in. "Disconnect" is remembered, also over a restart.
- No handshake for 3 minutes: the endpoint name is looked up again every 30 s. Still nothing: the announced
  next address (`next`) is tried, then the previous one, in turn. The one that answers becomes current; the
  other stays as the way back. The server announces `next` through the running tunnel before it moves.
- Crash: Windows starts the service again at once (after 1 and then 5 seconds when it keeps crashing).
  It starts with Windows, not delayed.
- Uninstall removes the program, the service, adapter and rules. It asks whether to remove the saved sign-in
  and VPN profile too (they stay unless you say so); removing the profile starts the old WireGuard tunnel again.

## Protection

One set of Windows firewall rules, made by the service (`internal/vpn/machine/rules.go` decides,
`internal/vpn/firewall` holds a shortened copy of WireGuard's own firewall code). They hold while the person **wants**
to be connected, so also when the VPN has dropped. New rules are in place before the old ones go, and
before the running tunnel stops: Reconnect, a new key and new settings leave no gap.

| Rule | When | What |
|---|---|---|
| DNS leak protection | on unless switched off | port 53 and 853 only to the VPN's DNS servers, through the VPN; Windows' own DNS over HTTPS too |
| IPv6 | with it, when all traffic goes through the VPN | refused at once everywhere; if the server gives an IPv6 address, only through the VPN |
| The VPN's networks | always, when only some networks go through the VPN | never over another connection |
| Kill switch | off unless switched on | nothing but the VPN goes out |

- **DNS**: the VPN's adapter has the lowest metric, so Windows asks the server first, for every name. The
  others are refused at once, not after a wait. Windows' DNS cache is emptied when this switches on and off. While the VPN is
  down no name resolves, and the app says so. A Wi-Fi with a sign-in page needs Disconnect first. Without a DNS server in
  the settings there is nothing to protect. One outside the VPN's networks may still be asked directly.
- **Kill switch**: when all traffic goes through the VPN, the rules always hold. When only some networks do, a drop is
  noticed after up to 3 minutes; from then on everything is blocked until the server answers again. Home devices such as printers may then be out of reach.
- **Always allowed**: the service itself (it has to find the server), traffic inside the PC, DHCP, IPv6
  neighbour discovery. DNS to a program on the PC itself (127.0.0.1) is blocked too.
- **Everything ends** with Disconnect, switching it off, stopping the service and uninstalling. The rules belong to the
  service's process (a dynamic session), so nothing stays behind after a crash either.
- **Windows refuses the rules**: neither switch is shown as on, the menu says so, and it is tried again every second.
- **Check for leaks** tries, as an ordinary program, addresses that belong to nobody (192.0.2.53, 2001:db8::53). It sends nothing to an outside service.

What it does **not** cover:

- A browser or program with DNS over HTTPS of its own goes around the DNS rule. The server answers "does not exist"
  for `use-application-dns.net`, so Firefox uses the system's DNS unless the person chose otherwise. Whoever set another
  provider by hand still goes around it.
- Virtual machines, WSL and Hyper-V have their own network path, which these rules do not see.
- While the service is not running there are no rules: the first seconds of a PC start, the moment after a crash, and an update of the VPN part.
- Name rules of other software or a company (NRPT) stay; the servers they name are blocked. The leak check mentions them.
- Names asked on the local network itself (mDNS, LLMNR) are not DNS and stay as they are.

## White label

Everything that carries the product's name is in `brand/brand.json` and `brand/icon.ico`, fixed when the installer is
built. No setting, registry value, command line or server message can change it. Two brands have their own
folders, service, pipe, adapter and registry names, so they can live on one PC.

## Still missing before strangers can use it

- A code-signing certificate (hook ready: `SIGN_CMD` in `build.sh`). Without it Windows warns at every download.
- A run on real PCs: Windows 10 and 11, the protection rules, sleep, network change, other VPN products, several user accounts.
- An outside security review of the service and pipe.
- ARM64 build (only 64-bit Intel/AMD today), translations, a privacy text and a support address.
- The server can be reached with a one-time code from outside only when its owner has set a public address.
