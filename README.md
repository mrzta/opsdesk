# OpsDesk VPN

**Your own VPN, on a server you rent or own.** One command sets it up; the apps for Windows, Android and Ubuntu connect with one
button. With a Private Internet Access account your devices go straight to an exit node in another country, and your own
server never carries that traffic.

**You need:** a server you rent (a VPS, the smallest one will do) and about 20 minutes. You don't have to know anything about servers. OpsDesk is free: no account
with us, no cloud, and we get no data.

## Set it up

Have the e-mail from your hosting company ready. It has a **number** like `203.0.113.25`, the name `root` and a **password**. Can you still choose? Take
Ubuntu 24.04, and a processor from Intel or AMD, not ARM. In the lines below, use your own number.

**1. Sign in to your server.** On your PC press Start, type `Terminal` and press Enter. A black window opens. Type this and press Enter:

```
ssh root@203.0.113.25
```

- The first time it asks whether you want to continue. Type `yes` and press Enter.
- Copy the password from the e-mail, right-click in the black window and press Enter. **You see nothing while you paste. That is normal.**
- Some servers want a new password at once: paste the old one again, then type a new one twice.

*You see:* a line that ends in `#`. You are on your server now.

**2. Install OpsDesk.** Copy this line, right-click in the black window and press Enter:

```sh
curl -fsSL https://raw.githubusercontent.com/mrzta/opsdesk-vpn/main/docker/install.sh | sh
```

It asks to install Docker, the program that OpsDesk runs in. Press Enter. A lot of text follows, also a warning from Docker. That is normal.

*You see:* **"The server is ready. This is your link:"** and a link. Leave this window open.

- **Never send this link to anyone:** whoever opens it first owns the server. After step 3 it is of no more use.
- *"curl: command not found"?* Run `apt update && apt install -y curl`, then the line again.
- *Is your name on the server not root?* End the line with `| sudo sh`.
- *Do you have a domain name?* Then the server can get a certificate that browsers trust, and nobody sees a warning. You can do that now or at any time later: [a name for your server](#a-name-for-your-server).

**3. Make your account.** In the black window, drag with the mouse over the whole link, from `https` to the last letter, and press Ctrl+C. Open your browser,
click in the bar at the top, press Ctrl+V and Enter.

- The browser warns once, because your server made its own certificate (with a name it does not). In the black window stands the **check code of this server**. In the browser, click on *Not secure* and then on the
  certificate: its *SHA-256 fingerprint* has to be the same. Then *Advanced* and *Continue*. Is it another one? Stop: somebody is in between.
- Take a long password that you use nowhere else, and write it down: anyone on the internet can reach this page.
- Then it asks for an **authenticator app** on your phone, like Google Authenticator. Scan the picture with it and type the 6 digits. Keep the recovery codes.
- Now press **Add person** at the top, and type your own first name and mail address. The page offers to set up mail for invitations: skip that for now if you like. You get a **code** for a phone, and under *Type it by hand* three things for a PC: a **server**, a **name** and a **password**. Leave that page open.

*Does the page not open?* On the website of your hosting company, look for *Firewall*, *Security group* or *Network*. Let two things in, from everywhere:
**TCP 8090** and **UDP 51820**. Leave all other rules as they are, above all the one for port 22: that is your own way in. *(Is the server at home? Forward
the UDP port in your router instead.)*

**4. Your PC.** Open the [newest version](https://github.com/mrzta/opsdesk-vpn/releases/latest) and download the file that ends in **`-x64.msi`**. You do not
need the others.

- Your browser and Windows warn, because they do not know us yet. Go on only when the file is from this page: *Keep*, then **More info** and **Run anyway**.
- Tick *I accept*, then Next, Install, Yes, Finish.
- *Does Windows say that Smart App Control blocked it?* Leave that protection on, and see *Without our app* below.
- Paste the link of your invitation and press **Next**. No link? Type the server, then the name and the password.

*Ubuntu 26.04 or newer instead?* Open a terminal and type `sudo snap install opsdesk-vpn`. Start the app: it says what Ubuntu still has to allow. It then updates itself.

*You see:* **Protected**. *Does it say that the server did not answer?* Open UDP 51820 too, as in step 3.

**5. Somebody else?** Press **Add person** again, and type their name and mail address: the invitation goes there by itself, once your server has a mail account. It works once, and the page that it
opens says what to do on a phone and on a PC. Everybody has up to ten devices. They can connect and choose the exit, and nothing else. A new invitation later? Press the three dots at the person, then
**Invite by mail or link**.

**6. Your Android phone.** On the phone, open the [newest version](https://github.com/mrzta/opsdesk-vpn/releases/latest), download the file that ends in **`.apk`** and open it.

- Android asks whether your browser may install apps, and warns, because the app is not in the Play Store. On a Galaxy phone, turn Auto Blocker off for this, **and
  on again afterwards**.
- Open the app, press **Scan the code** and point the phone at the code of step 3. *Is that page closed?* Press **Device** beside your name, then **Show the code**. *Does the camera not
  work?* Press **Enter it by hand** and type the server, the name and the password.
- Android asks if the app may set up a VPN. Every VPN app gets this question. Choose OK.

*You see:* **Connected**. Now let nothing slip past: open *Protection and settings*, *Open Android's VPN settings*, and turn on **Always-on VPN** and **Block
connections without VPN**.

**7. Hide it from your own server too, with Private Internet Access (if you want).** So far your server, and the company you rent it from, can see which sites you
visit. With an account of [Private Internet Access](https://www.privateinternetaccess.com) your devices go straight there instead.

- Open the web page of your server again: in the app under *Settings*, **Manage the server on its web page**.
- Press **Add** next to *Exit Nodes*. Fill in the name (like `p1234567`), the password and a country.
- Then press **Route all here** at it, or choose it on each device: **Going out through**, and the name that starts with *PIA*.

*You see:* "Going out through PIA-…". If it stops working you have no internet until it is back, or until you press Disconnect. **After Disconnect nothing is protected.**

**Without our app** (iPhone, iPad, Mac, another Linux, or a PC that refuses it): on the web page press the three dots beside **Add person**, then **iPhone, router or other device without our app**, and use the code or the file in the free
WireGuard app. That app can't go straight to
Private Internet Access, so your server then still sees where you go.

## Who sees your traffic

| Your internet goes out through | Your server sees | The exit sees |
|---|---|---|
| **Private Internet Access**, in the Windows, Ubuntu or Android app | which exit you chose, nothing you do | where you go, from your home address |
| Private Internet Access, with the plain WireGuard app | where you go | where you go, from your server's address |
| Another provider's WireGuard file, or another server of yours | where you go | where you go, from your server's address |
| **Your server** (no exit chosen) | where you go, and so can the company you rent it from | |

Your internet provider only sees that you use a VPN. Your server keeps, for up to two years, when each device was online and how much it
used, never which sites; names that it looks up for you are asked at Quad9 unless you choose another DNS server. What websites receive over HTTPS stays between you and them. While an exit does
not answer, its devices have no internet: nothing goes out another way, unless you allowed that for a device.

## What else it does

- **Devices:** add one with a QR code, a file or a one-time link; see who is connected; switch one off, or let it end by itself.
- **Guests:** at a device or a person choose *What it may reach*: only the internet, the devices of the same person, the ones you pick, or everything. Without a rule the switch in Settings counts.
- **Names instead of addresses:** choose an ending on the web page, like `vpn.example.com`, and your devices reach each other as `lenovo.vpn.example.com`. You can name a printer or a disk too. In the apps, **Your devices** lists them.
- **Your network at home, from anywhere:** a Windows or Ubuntu PC there can share the network it is on. In its app press **This network (LAN)** and switch it on, then allow it on
  the web page. Your other devices reach the printer or the disk there while that PC is on.
- **Mail,** if you want: with a mail account of yours the server tells you when an exit node is gone or back, a device was added, somebody signed in to the page, or a
  new version is out. You choose which, under *Settings*. Invitation links can go out by mail too, never a password.
- **DNS:** ad blocking on every device, with block lists of your choice, and lookups that leave through the same exit as the rest.
- **Windows:** nothing gets past the VPN while it is on, also when it drops, also when its service crashes or is stopped, but for the first moment of a PC start. All of it is in
  [desktop/README.md](desktop/README.md#protection).
- **Ubuntu:** the same protection, with the WireGuard that is part of Linux. While the PC starts, traffic can go out without it for a moment: [desktop/gtk/README.md](desktop/gtk/README.md#protection).
- **Android:** a widget, a Quick Settings tile, and Android Auto outside the VPN. Only Android itself can let nothing past a VPN: switch on *Always-on VPN* and *Block connections without VPN*,
  which the app shows you.
- **People:** everybody gets a name and a password of their own for the apps. Switch somebody off, or remove them, and all their devices end at once.
- **Your own account,** for the web page only, always needs a code from your phone as well. It can have passkeys, and shows which browsers are signed in.
- **The web page only from inside the VPN,** if you want: switch it on under *Settings*, *Web interface*. Then nobody on the internet gets to your sign-in page, and the apps and
  invitations go on working. Recommended as soon as your own PC is connected. A passkey does not work at that address, so sign in with your password and the code.

## Afterwards

The apps update themselves. For the rest, sign in to your server as in step 1:

| | |
|---|---|
| Update the server, about once a month | run the line from step 2 again, without a name: it knows yours. Without one it also shows the check code again |
| No internet, and the app waits for your server | restart the server on your hosting company's website. If you can't wait, press Disconnect, but then you are not protected |
| Is it working? | the PC says **Protected**. Press **Protection**, then **Check for leaks** |
| New phone or PC | step 6 with a new code, or step 4 with the same three. Then remove the old one on the web page |
| Somebody forgot their password | on the web page, the three dots next to their name: **New password** |
| Another server, or another person on this device | Settings, **Sign out**, then sign in again |
| Forgot your own password for the web page | `docker exec -it opsdesk opsdesk-vpn-passwd` |
| Lost the two-factor codes, or a passkey | `docker exec opsdesk opsdesk-vpn-passwd --disable-2fa`, or `--remove-passkeys` |
| Turned the page off, or it only opens from inside the VPN | `docker exec opsdesk opsdesk-vpn-passwd --web-on` |
| Lost a phone | remove it on the web page, and make a new password for that person |
| An update did something wrong | the installer goes back by itself when the new version does not start. By hand: put `OPSDESK_IMAGE=ghcr.io/mrzta/opsdesk:4.4.0`, or another version, into `/opt/opsdesk/.env`, then `cd /opt/opsdesk && docker compose up -d` |
| See what goes on | `docker logs -f opsdesk` |
| Change a setting | edit `/opt/opsdesk/.env`, then `cd /opt/opsdesk && docker compose up -d` |
| Stop with it | first press Disconnect and uninstall the app on **every** device, or they wait for a server that is gone. Then delete the server on your hosting company's website |
| Remove it, but keep the server | `cd /opt/opsdesk && docker compose down -v`, then delete `/opt/opsdesk`, `/etc/opsdesk-vpn` and, if nothing else uses it, `/etc/wireguard` |

**Back up** `/etc/wireguard`, `/etc/opsdesk-vpn`, `/opt/opsdesk` and the volume `opsdesk-state`: they hold every key, so keep the copy safe. To
move to another server, put them there before the first start, or press *Download* at the backup in Settings, choose a password for the file, and choose *Restore a backup here* in the new server's Settings. The accounts of Private Internet Access and of your mail are not in it: add them again, the first with the same place. The mail addresses of people are encrypted in it, and only the same server can read them.

## Settings

All of them, with what they mean, are in [`docker/env.example`](docker/env.example). The ones you may want:

- **Close the page to the internet:** `WEB_IP=127.0.0.1`. It then opens through the VPN only, and nobody new can sign in to the apps from outside, so
  connect your devices first. Open is fine too: your account needs a code from your phone.
- **A trusted certificate,** which passkeys need: give your server [a name](#a-name-for-your-server). Does another web server have port 443 on it? Then let that one be the reverse proxy in front, and set
  `OPSDESK_TRUSTED_PROXY` to its address and `OPSDESK_VPN_CANONICAL_URL` to the name in the browser. It must pass on `Host`, `X-Forwarded-For` and WebSocket upgrades, without buffering.
- **The server itself on the VPN address,** for SSH for example: use [`compose.host.yaml`](compose.host.yaml) as `compose.yaml`. Devices then also stay
  connected during an update. Port 53 on the VPN address must be free.

### A name for your server

With a domain name, like `example.com`, your server gets a certificate from [Let's Encrypt](https://letsencrypt.org), free of charge, and renews it by itself. The web page and your invitations then open without a
warning, and passkeys work. Your apps and devices notice nothing. Without a name everything stays as it is.

1. At the company where you have the domain, add an **A record**: the name `vpn`, and as its value the address of your server. No proxy in between: at Cloudflare, *DNS only*.
2. Let **TCP 443** in from everywhere, beside the two of step 3 above. Is the server at home? Forward it in your router.
3. Run the line of step 2 again, with your name in it. After `| sudo` it goes in the same place, before `sh`:

```sh
curl -fsSL https://raw.githubusercontent.com/mrzta/opsdesk-vpn/main/docker/install.sh | OPSDESK_VPN_DOMAIN=vpn.example.com sh
```

*You see:* `OpsDesk is running: https://vpn.example.com/`. Take that address from now on, without a number at the end. The same is on the page under *Settings*, *Web interface*, which also makes the line for you.

- The name becomes public, because every certificate is in a public list. Whoever finds it there finds the sign-in page, or nothing when the page only opens from inside the VPN.
- *No certificate?* The installer and the page say what is wrong, mostly the record or the port. The server tries again by itself, and the old address goes on working meanwhile.
- With *Only from inside the VPN* on, your own page stays at `https://10.8.0.1:8090`, with the server's own certificate. The invitations have the name.
- A renewal that fails for weeks is in the mails about *This server*, if you have those on. The VPN does not depend on it.
- Keep port 443 free of other web servers. After a restart of the machine whoever starts first has it, and when that is another one OpsDesk does not start. Then run the line of step 2 again: it goes on
  without the name, and says so.
- To stop with it, run the line with nothing after `OPSDESK_VPN_DOMAIN=`. Sign in with your password then: a passkey belongs to the name. Devices that joined with an invitation to the name stay connected; when
  somebody signs in on one again, they type the server's address.

## For developers

One Go program is the whole server: `cmd/opsdesk` starts it, `internal/root` is the only part with rights, `internal/server` the page and
its API, `frontend` the screens. `desktop` is the Windows app and the Ubuntu app (Go) and `android` the Android app (Kotlin). `sh scripts/ci.sh` runs every
check, as GitHub does before each release. How it fits together: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

Ideas and bug reports are welcome as issues; security problems please [in private](SECURITY.md). [What changed](CHANGELOG.md).

## Licence

OpsDesk VPN is open source, under the [GNU Affero General Public License](LICENSE), version 3 or later. You may use it, change it, fork it and sell it. Whoever passes on a changed
version, or lets others use one over a network, gives them its source code under the same licence. The name OpsDesk and the logo stay with this project. Should it ever stop, anybody can carry on:
[NOTICE.md](NOTICE.md) says what a fork needs. WireGuard is a registered trademark of Jason A. Donenfeld.
