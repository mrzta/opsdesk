# Set it up, step by step

For who never rented a server before: every step, with what you see and what to do when it goes wrong. The short version is on the [front page](../README.md#set-it-up).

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
- *Do you have a domain name?* Then the server can get a certificate that browsers trust, and nobody sees a warning. You can do that now or at any time later: [a name for your server](SERVER.md#a-name-for-your-server).

**3. Make your account.** In the black window, drag with the mouse over the whole link, from `https` to the last letter, and press Ctrl+C. Open your browser,
click in the bar at the top, press Ctrl+V and Enter.

- The browser warns once, because your server made its own certificate (with a name it does not). In the black window stands the **check code of this server**. In the browser, click on *Not secure* and then on the
  certificate: its *SHA-256 fingerprint* has to be the same. Then *Advanced* and *Continue*. Is it another one? Stop: somebody is in between.
- Take a long password that you use nowhere else, and write it down: anyone on the internet can reach this page.
- Then it asks for an **authenticator app** on your phone, like Google Authenticator. Scan the picture with it and type the 6 digits. Keep the recovery codes.
- Now open *People*, press **Invite person**, and type your own first name and mail address. The page offers to set up mail for invitations: skip that for now if you like. You get a **code** for a phone, and under *Type it by hand* three things for a PC: a **server**, a **name** and a **password**. Leave that page open.

*Does the page not open?* On the website of your hosting company, look for *Firewall*, *Security group* or *Network*. Let two things in, from everywhere:
**TCP 8090** and **UDP 51820**. Leave all other rules as they are, above all the one for port 22: that is your own way in. *(Is the server at home? Forward
the UDP port in your router instead.)*

**4. Your PC.** Open the [newest version](https://github.com/mrzta/opsdesk-vpn/releases/latest) and download the file that ends in **`-x64.msi`**. You do not
need the others.

- Your browser and Windows warn, because they do not know us yet. Go on only when the file is from this page: *Keep*, then **More info** and **Run anyway**.
- Tick *I accept*, then Next, Install, Yes, Finish.
- *Does Windows say that Smart App Control blocked it?* Leave that protection on, and see *Without our app* below.
- Paste the link of your invitation and press **Next**. No link? Type the server, then the name and the password.

*Ubuntu 26.04 or newer instead?* Download [opsdesk-vpn-desktop-amd64.deb](https://github.com/mrzta/opsdesk-vpn/releases/latest/download/opsdesk-vpn-desktop-amd64.deb), open a terminal in that folder and type `sudo apt install ./opsdesk-vpn-desktop-amd64.deb`. Start **OpsDesk VPN** from the apps. It then updates itself, once a day.

*A Linux PC without a screen, like a server or a Raspberry Pi?* Type these three lines in its terminal. On a Raspberry Pi, write `arm64` in place of
`amd64`, twice:

```sh
curl -fLO https://github.com/mrzta/opsdesk-vpn/releases/latest/download/opsdesk-vpn-amd64.deb
sudo apt install ./opsdesk-vpn-amd64.deb
sudo opsdesk-vpn up
```

The last one asks for the link of your invitation: paste it and press Enter. `opsdesk-vpn help` shows the rest. It is for Debian 12 and Ubuntu 22.04, or
newer ([more](../desktop/gtk/README.md#without-a-screen)).

*You see:* **Protected**. *Does it say that the server did not answer?* Open UDP 51820 too, as in step 3.

**5. Somebody else?** Press **Invite person** again, and type their name and mail address: the invitation goes there by itself, once your server has a mail account. It works once, and the page that it
opens says what to do on a phone and on a PC. Everybody has up to ten devices. They can connect and choose the exit, and nothing else. A new invitation later? Press the three dots at the person, then
**Invite by mail or link**.

**6. Your Android phone.** On the phone, open the [newest version](https://github.com/mrzta/opsdesk-vpn/releases/latest), download the file that ends in **`.apk`** and open it.

- Android asks whether your browser may install apps, and warns, because the app is not in the Play Store. On a Galaxy phone, turn Auto Blocker off for this, **and
  on again afterwards**.
- Open the app, press **Scan the code** and point the phone at the code of step 3. *Is that page closed?* On the page *People*, press the three dots at your name, then **Add a device**. *Does the camera not
  work?* Press **Enter it by hand** and type the server, the name and the password.
- Android asks if the app may set up a VPN. Every VPN app gets this question. Choose OK.

*You see:* **Connected**. Now let nothing slip past: open *Protection and settings*, *Open Android's VPN settings*, and turn on **Always-on VPN** and **Block
connections without VPN**.

**7. Hide it from your own server too, with Private Internet Access (if you want).** So far your server, and the company you rent it from, can see which sites you
visit. With an account of [Private Internet Access](https://www.privateinternetaccess.com) your devices go straight there instead.

- Open the web page of your server again: in the app under *Settings*, **Manage the server on its web page**.
- On the page *Exit nodes*, press **Add exit node**. Fill in the name (like `p1234567`), the password and a country.
- Then press the three dots at it and **Choose devices for it**, or choose it on each device: **Going out through**, and the name that starts with *PIA*.

*You see:* "Going out through PIA-…". If it stops working you have no internet until it is back, or until you press Disconnect. **After Disconnect nothing is protected.**

**Without our app** (iPhone, iPad, Mac, another Linux, or a PC that refuses it; a Debian or Ubuntu PC without a screen has our app, see step 4): on the web page open *Devices*, press **Add device**, then **WireGuard app**, and use the code or the file in the free
WireGuard app. That app can't go straight to
Private Internet Access, so your server then still sees where you go.

What comes after that, like updates, backups and a name for your server: [SERVER.md](SERVER.md).
