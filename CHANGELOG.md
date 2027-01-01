# Changelog

## 4.26.0 (2027-01-01)

**A new web page, PCs that reach each other directly, and a server that is hard to break.**

- **The web page is new.** Devices, people and exit nodes are lists now, with what you look for in view: who is online, the address and the name of each, and how it is connected. Press a device for its details and for everything that you can do with it. The settings are in parts with a list beside them. It works on a phone, in the dark, and with the keyboard alone. The pages for signing in and for an invitation have the same look.
- **Your PCs reach each other directly, by themselves.** Until now that had to be switched on with a command on both, and only the program for a terminal could do it: everything else went through the server. Now the apps for Windows and Ubuntu and the program for a terminal do it without being asked. Two PCs behind the same router find each other on the network there. Where the routers do not let it work, the server carries it as before. `opsdesk-vpn status` says *direct* or *through the server* for each. To end it for one PC: *Connect to your other devices directly* in its settings, or `sudo opsdesk-vpn set --direct=false`. It needs this version on the server and on both PCs, and phones are not part of it yet. A device that may reach yours then knows the address of your internet connection.
- **The direct way of 4.24 and 4.25 lost the other PC again and again** for about a minute while nobody used it, and for as long when one of the two went back to the server. Both now keep it open, notice within about 20 seconds that it ended, and change back together. A device that you remove on the server loses its direct way at once, or within five minutes where the app is closed. On Ubuntu a device that comes directly reached more than the PC's address in the VPN, like the containers there: no longer.
- **An update of the server that goes wrong leaves it as it was.** The installer saves the keys, the settings and the accounts first, waits until the new version works, and goes back to the one before when it does not. The line that installed the server also updates it; the page shows that line now. [How to go back, back up, restore and find a fault](docs/SERVER.md#update).
- **Security of the server:** behind a reverse proxy a visitor could choose the address that they seem to come from: that got around the limits on tries, and could pass for a device of the VPN. If you use a proxy, update soon. Whoever only began to sign in, many times, could keep others out. The link of an invitation could be made to lead to another server. Where nobody is signed in an error no longer says what went wrong inside. Switching on the second factor signs out every other browser. Keys are written whole or not at all. A one-time code is used up only when it worked.
- **Nothing stops for one bad moment:** a fault while answering one name no longer ends the names for everybody, and a change is finished also when whoever asked for it hangs up.
- **Android:** on the locked page of the app, the button for the password took the phone off the VPN without asking who pressed it. It is there now only when the phone has no screen lock, or cannot read it.
- **Ubuntu package:** the VPN's service has only the rights that it uses, and an update that breaks off starts the VPN again.
- **cloudflare-ddns:** the token can come from a file (`CLOUDFLARE_API_TOKEN_FILE`), and an update that fails keeps the old one running.
- **WireGuard in the server's own Linux.** It is not in the image: a container uses the Linux of the server. The installer loads it now, also for the next start, and says when the server does not update itself or waits for a restart.
- **WireGuard is kept up to date.** Every Monday the published image of the server is looked at: is there a newer WireGuard, or a vulnerability with a fix that was not known when it was built. Then the maintainer gets a message, and publishing again takes it. The WireGuard library of the Android app is watched now too, as that of the desktop apps was.

## 4.25.2 (2027-01-01)

- The scan of the image (Trivy) runs for every change now, not only for a release: a critical or high vulnerability that has a fix stops a pull request.

## 4.25.1 (2027-01-01)

- **The installer looks first whether the server is ready.** Before a first install starts anything it checks that the server's Linux has WireGuard, that the port of the VPN and the port of the page are free, and that the disk has room. What is wrong is said all at once, with what to do, and nothing is started. With a name it also says where the name leads, and which program has port 443.
- 4.25.0 did not come out: the new test of the uninstall script removed the image that the release was about to publish. This version has all of 4.25.0.
- **A page of its own for a reverse proxy:** `docs/REVERSE-PROXY.md`, with what goes through the proxy and what never does, nginx, Caddy and Traefik, a proxy on another machine, how to see that it works, and what the usual faults look like.

## 4.25.0 (2027-01-01)

- **The VPN no longer hangs on a name.** A server that devices find by a name, like `vpn.example.com`, now also tells the apps its addresses themselves. When the name is not found, or one address does not answer, the tunnel goes on at another one after 15 seconds, and back when that one stops. WireGuard knows the server by its key, so nothing else changes. For the apps on Windows and Ubuntu and the package for a terminal; not yet on Android, and not for a WireGuard profile without the app.
- **One installer, with or without a reverse proxy.** A first install asks for the server's name. With port 443 free the server gets its own certificate, as before. When another program has port 443, mostly nginx, Caddy or Traefik, the installer no longer drops the name: it puts the page behind that proxy, writes the two settings for it, and prints the lines to add to the proxy. The VPN itself never goes through a proxy.
- **A script that takes the server off again:** `docker/uninstall.sh` removes the program, the data, the keys and what a server in the host's network left behind. It asks first; `OPSDESK_UNINSTALL=yes` asks nothing, for trying the installer again and again, and `OPSDESK_KEEP_DATA=1` keeps the VPN for the next install. See `docs/SERVER.md`.
- The addresses are what the name gives, IPv4 first and IPv6 after it. `OPSDESK_VPN_ADDRESSES` in `.env` names them by hand, for an address that the name does not give. The server does not yet find its own IPv6 address, and the installer does not ask for it.

## 4.24.1 (2026-12-31)

- **From the app with a window to the package for a terminal without a new invitation:** the first command with `sudo` takes the server over from the app that was on the PC before. Until now `opsdesk-vpn` said that the PC was not connected to a server, while its VPN ran.
- **Two devices can share the same network, one as the spare of the other.** When a second device in the same place offers a network that is shared already, the question now has **Both, in the same place**: the server sends the traffic through the one that answers, and moves to the other within about two minutes when it is off. **Only this one** stops the first, as before. Two different places with the same addresses still can't both be shared: say "both" only for devices on the same router.
- Removing the package with the window no longer says that a service it never had could not be stopped.

## 4.24.0 (2026-12-31)

**A PC with Debian or Ubuntu can be an exit node, and can share its network from a terminal.**

- **A device of yours as an exit node:** `sudo opsdesk-vpn set --advertise-exit-node` on a PC with the package for a terminal. The server's page asks you once whether to allow it. It is then in the list of exit nodes, on the page and in every app, and the internet of the devices that you send there leaves from that PC's connection. It carries only addresses on the internet, not the network that the PC is on, and IPv4 only. `--advertise-exit-node=false` ends it.
- **Device to device, without the server in between (a first step):** `sudo opsdesk-vpn set --direct` on two PCs with the package for a terminal. They then talk to each other directly where the routers on both sides allow it, and through the server where not; `opsdesk-vpn status` says `online, direct`. It is off until you switch it on, on both, and not yet in the apps for Windows and Android or the app with a window. Each device learns the internet address of the other.
- **Share the network of a PC without a screen:** `sudo opsdesk-vpn set --advertise-routes`, as the apps with a window could already. `opsdesk-vpn status` says what became of both.
- **Two PCs on the same network:** when one shares it already, the question for the other now has **Share this one instead**. Before, you had to find the first one and stop it there.
- A PC can now share its network and be an exit node at the same time.
- **Check for Updates in the Ubuntu app** that came as a package: the button starts the update at once. Before, the app said that it does not update itself, which was no longer true.

## 4.23.0 (2026-12-31)

**The app with a window for Ubuntu comes as a package of its own, and keeps itself up to date.** Until now it was only a snap, and a new version had to come through the snap store.

- **`opsdesk-vpn-desktop-amd64.deb`,** for Ubuntu 26.04 or newer: `sudo apt install ./opsdesk-vpn-desktop-amd64.deb`, and OpsDesk VPN is in the list of apps. It has the same window and the same service as the snap.
- **Once a day it looks for a new version** on the project's release page and installs it, as the package for a terminal does, and only a file that the project's key signed. To switch that off: `sudo systemctl disable --now opsdesk-vpn-update.timer`.
- **One of the two packages on a PC:** the one with the window and the one for a terminal do not go together yet. Each has its own way to sign in.
- The snap stays, as a file on the release page.

## 4.22.1 (2026-12-31)

**Faults that a review of the whole code found.**

- **Signed in to the page:** you stay signed in while you work, and are signed out 12 hours after the last time, or after a week. Until now it was 12 hours after signing in, in the middle of the work.
- **"Sign out every browser" and switching two-factor sign-in off** say so when the server could not save it. Until now they said it was done.
- **Android:** an invitation is used only after you said that the VPN of another server may go. A no used it up.
- **An update of the server that fails** puts back its settings and compose file too, not only the version from before.
- **The package for Debian and Ubuntu,** removed and installed again, keeps itself up to date as before. Who had switched that off keeps it off.
- **The list of files of a release says what each file is:** "OpsDesk VPN for Windows", "for Android", and so on. The other files are marked as what the apps update themselves with.
- **The service on a PC:** who may not change the VPN is told so at once, and cannot keep the others waiting. An app that is open during an update reads the answer of the new service.

## 4.22.0 (2026-12-31)

**The app for a terminal says less, and shows your devices.** The first step of making every app work the way people know from other VPNs of this kind.

- **`opsdesk-vpn status` is a table:** this PC and your other devices, each with its address, its name, whose it is and whether it is online. Below it is only what is wrong.
- **The names of your devices come by themselves,** in every app. Nobody is asked any more, also not when they end in a domain of the internet, and `names allow` is gone.
- **New words:** `up` also connects a PC for the first time and asks for the invitation, `ip`, `ping NAME`, `exit-node list`, `set --exit-node=NAME`, `set --auto-update`, `logout`. The words of before still work.
- The server tells an app the address of its device, and of the others whose they are and whether they are there.

## 4.21.0 (2026-12-31)

**The package for Debian and Ubuntu keeps itself up to date.** Until now somebody had to download and install every new file.

- **Once a day it looks for a new version** on the project's release page and installs it. The VPN stays on meanwhile.
- **It takes only a file that the project signed** for that version, with the same key and the same check as the app for Windows. Nothing of the PC is sent.
- **`sudo opsdesk-vpn update`** does it now, **`update off`** ends doing it by itself, and `update on` brings it back. A package from before this one is updated by hand once more, and then no more.

## 4.20.1 (2026-12-31)

- **`opsdesk-vpn list`** in the app for a terminal: this PC and your other devices, with their addresses, their names and the word that is enough. `names` says the same.

## 4.20.0 (2026-12-31)

**Every device knows its name, and the others by one word.** With an ending for the names (Settings, Names), like `int.example.com`:

- **A device is told what the others call it.** The app for a terminal shows it: `opsdesk-vpn status` has a line `This PC: mac.int.example.com`, and `status --json` has it as `name`.
- **One word is enough:** `ssh nas` and `http://nas` work on a PC with Windows or Linux, as `nas.int.example.com` does. The word of the PC itself and `localhost` stay what they are.
- **Nobody has to know a command for it.** The app for a terminal asks about the names right after `join`, once, when the ending is a domain of the internet. With an ending that only exists in the VPN there is nothing to ask.

**Ad blocking blocks again.** HaGeZi's lists are gone from GitHub, so a server with only that list, as every new one has, blocked nothing.

- **They come from the project's own mirror at GitLab now,** with the same content. A server that has a list from the old place fetches it from the new one when it starts after the update: nothing to do.

## 4.19.3 (2026-12-31)

**The app for a terminal connects on a fresh Debian.** There `join` waited at "Connecting..." and never connected.

- **Why:** systemd-resolved, which the VPN sets its DNS server through, came in the same installation and ran, but nothing could talk to it until it was started again.
- **Now** the package and the VPN part each start it again when that is so, by themselves. `join` looks for it before it uses the link, which works once.
- **Is it so on your PC?** `sudo systemctl restart systemd-resolved`, and the VPN connects within a minute.

## 4.19.0 (2026-12-31)

**For a PC without a screen.** A server, a Raspberry Pi or any Debian or Ubuntu PC that you only reach in a terminal joins with the link of an invitation.

- **One file to install,** always at the same address: [opsdesk-vpn-amd64.deb](https://github.com/mrzta/opsdesk-vpn/releases/latest/download/opsdesk-vpn-amd64.deb), or [arm64](https://github.com/mrzta/opsdesk-vpn/releases/latest/download/opsdesk-vpn-arm64.deb) for a Raspberry Pi. Then type `sudo opsdesk-vpn join` and paste the link. That is all: no name and no password.
- **The same protection as the Ubuntu app:** the key is made on the PC, nothing goes past the VPN while it is on, and it is back after a restart.
- **The rest in one command each:** `status`, `up`, `down`, `exit` for where the internet goes out, `kill-switch`, `dns-protection`, `leaks`, `names`, `leave`, and `signin` for who has a name and a password.
- **For scripts:** nothing is used up unless somebody says yes or the command has `--yes`, `status --json` is for programs, and `status` ends with 3 when the VPN is not connected.

## 4.18.0 (2026-12-30)

**A certificate that browsers trust.** Do you have a domain name? Then your web page and your invitations open without a warning.

- **Your server gets the certificate by itself,** from Let's Encrypt, free of charge, and renews it. Give it a name once: *Settings*, *Web interface*, *How* says what to do and makes the line to run.
  It needs TCP port 443. Without a name everything stays as it is.
- **The apps notice nothing.** They go on knowing your server by its own certificate, at its own port.
- **Passkeys and invitations take the name** as soon as the certificate is there, and the address in a code no longer has to be typed when you are inside the VPN.
- **When something is wrong the page says what,** in plain words, and tries again by itself. A renewal that keeps failing is in the mails about *This server*.
- **The VPN comes first:** a wrong name, a closed port or another web server on port 443 never keeps it from starting.

## 4.17.0 (2026-12-30)

**Airtight, the rest of it.** Update the server first, then the apps.

- **Android: nothing opens by itself.** When a new invitation gets no answer from its server, the phone used to switch the VPN off after half a minute. Now nothing leaves the phone until you decide. An
  update no longer installs by itself while traffic could go past the VPN, and the first page asks for Android's own block until it is on.
- **Android: the tile and the widget ask who is there** before they switch the VPN off, when the app opens with a fingerprint or face.
- **The owner hears of guessing:** many wrong passwords, or wrong codes after the right password, send a mail when the mails about signing in are on, and more of them when it gets much worse.
- **Under each person you see their invitation:** whether it was used, when, and from which address. So you notice when somebody else had the link.
- **Nobody can lock somebody else out** any more by typing wrong passwords for their name.
- **A device's code, file or link asks for your password** when you did not type it within the last ten minutes: it gives away the key of that device.
- **IPv6 of an old server:** devices reach each other and the home network over it no longer, whatever the rules for them say.
- **The Android app is signed on a machine of its own,** which runs nothing that was downloaded for building it.
- **What shares your home network has fewer rights:** on Ubuntu it is no longer root, and on Windows it can no longer change anything on the PC.
- **A backup can not choose a folder** on the server that it is restored on.

## 4.16.0 (2026-12-30)

- **An update waits a day before it installs by itself,** on Windows and on Android. Should somebody ever publish a version in the owner's name, that is the time in which it can be taken back.
  The day counts for the very file: one that is replaced or taken back meanwhile starts again, and a wrong clock on your device changes nothing. *Install* does not wait, so press it when a
  version fixes something that matters to you. On Ubuntu the snap store decides when.
- **The apps make their own key,** also with an invitation or a name and a password. The private half never leaves the phone or PC, so whoever gets into the server, or gets a backup, cannot
  pose as that device. A device that is there already changes over when somebody signs in on it again. Its old key works until the new one has connected, so nobody is cut off halfway, and then the
  server deletes it.
- **A new device always stays with its person.** When a busy server was just listing the devices while somebody signed in on a new one, it could forget whose that was. Switching the person off
  then did not reach it. Look through your list once: one that is somebody's and stands under nobody can be given to them again.

## 4.15.0 (2026-12-30)

**Less that a stranger can reach, on the server and in all three apps.** Update the server first, then the apps.

- **The admin's web page only from inside the VPN,** if you want: Settings, *Web interface*. Then nobody on the internet gets to your sign-in page. The apps and invitations go on working, and one
  command on the server opens it again.
- **A backup is locked with a password** that you choose when you download it. Whoever finds the file can do nothing with it, and without the password neither can you. Older backups can still be
  restored.
- **The apps never send an invitation to a server that they can not be sure of.** Before, they asked you whether it was yours. Links of your server name its certificate already, so nothing changes
  for those.
- **A link that opens the Android or the Ubuntu app is a question first.** Until you say yes, no server hears from your device.
- **An invitation that goes out by mail works for 3 days,** no longer for 7. You can still choose another time when you copy a link.
- **Who comes through the VPN stays at the VPN's address** on the web page, and is not sent on to the server's name outside.
- **Every part that the Android app is built from is checked** against a list, so nobody can change one of those unseen. Signing in with a passkey now has tests of its own.
- **The documents and the text in the snap store** say what the protection does while a PC starts.

## 4.14.0 (2026-12-30)

**Only you open this PC.** Until now a PC that wanted to be in the VPN was open while the VPN part of the app did not run.

- **Windows stays closed** when that part crashes or is stopped, while you run an installer yourself, at a shutdown, and when the PC starts. Disconnect opens it, and so does uninstalling.
- **Ubuntu stays closed** when that part is stopped and at a shutdown. Removing the app opens it. While the PC starts there is still a moment without protection.
- **Sharing your home network does not get stuck any more.** Fast transfers through a PC that shares its network could stand still for several seconds.
- **Should the app ever break,** uninstall it: that always gives the internet back. `desktop/README.md` has the other ways.

## 4.13.0 (published as a part of 4.14.0)

**OpsDesk VPN is open source now,** under the GNU Affero General Public License, version 3 or later. Anybody may use, change and fork it, and carry on should this project ever stop:
[NOTICE.md](NOTICE.md) says how. Versions before this one keep the licence that they came with.

- **The Windows app takes the link of an invitation,** as Android and Ubuntu do: paste it where the app asks for the server. No name, no password and no browser, and your password stays as it is.
- **No Wi-Fi can pose as your VPN.** A strange network that uses the same addresses as the VPN got what a PC sent to your own devices, unless the kill switch was on. Windows and Ubuntu now never
  send that outside the tunnel, and take no connection from there.
- **A PC does not ask strangers for names any more** (LLMNR and NetBIOS). Did you open an old disk or PC at home by its name? Use its address, like `192.168.1.20`.
- **An invitation only works with the very server that made it,** also when a company or a virus scanner looks into the connections of a device. **Update the server first:** behind your own
  reverse proxy, links from an older server do not work in the new apps.
- **Whoever is switched off while they join gets no device,** and a connection that breaks while somebody joins leaves none behind.
- **A link can not take the place of a question** that the Android app is asking, and Ubuntu too now asks before another server takes the place of yours, when only its address is the same.
- **Every build tries to leak.** The Ubuntu app has to pass that test before anything is released.
- **What the apps can not cover** is in the README in plain words.

## 4.12.3 (2026-12-30)

**Somebody from outside looked for weak spots.** These are fixed. **Update the server first, then the apps.**

- **An invitation can not be taken away by somebody in between any more,** when it is pasted into the app: on Ubuntu too the app now only goes on with the server whose certificate the link names.
  The mail sends people to the app, and no longer says that a warning of the browser is normal.
- **A link from a stranger can not replace your VPN unseen.** On Android the question *Replace the VPN on this phone?* now comes after every invitation of another server, whatever its name leads to.
- **The certificate of a new server is only good for that server.** Before, a PC that was told to trust it would have trusted it for every website. A server that you have already keeps its
  certificate, because the apps know it. Never add that one to the trusted certificates of a PC.
- **When you set up a server,** the installer and the README say how to compare its check code with what the browser shows.
- **Releases are made with exact versions** of the tools that build them, so nobody can change one of those unseen.
- **The documents said too much in two places:** who makes the key of a device, and which certificate the Android app takes.

## 4.12.2 (2026-12-30)

**Only the app for Ubuntu is different.**

- **It is in the snap store:** `sudo snap install opsdesk-vpn`, and from then on Ubuntu installs new versions by itself. Did you install it from a file? `sudo snap refresh --amend opsdesk-vpn`
  goes over to the store, and your connection stays.
- **Its icon has round corners,** as in the other apps, and the page in the store shows it.

## 4.12.1 (2026-12-30)

**Only the app for Ubuntu is different.**

- **It says what Ubuntu still has to allow:** the two lines to type, where it only said that a part of it is not running. It works as soon as they are typed, without a restart.
- **Ready for the snap store.** Once it is there, Ubuntu installs new versions by itself.

## 4.12.0 (2026-12-29)

**Update the server first, then the apps.** The apps for Windows and Ubuntu are the same as 4.11.1.

- **Scan a code, and the phone is connected.** The web page shows it when you add a person, and at *Invite by mail or link*. In the Android app press *Scan the code*: nobody types a server, a name
  or a password. It works once.
- **Add a person, and the invitation goes to their mail address by itself.** The address is asked for now. Does the server have no mail account yet? The person is added all the same, *Set up mail
  and send it* is right there, and the code on the screen works without any mail.
- **The mail on the phone itself:** open the link there and press *Connect this Android phone*. The app takes over, and no other app gets to see the invitation. On a PC the page shows the code.
- **Mail addresses are encrypted on the server,** those of people and those of your mail account, with the same key as its password. What is saved already is encrypted when the new version starts.
- **The code and the invitation link are the same thing,** so the link can also be sent and pasted. Both say which certificate your server has, so the app does not have to ask about it, and does
  not go on when another server answers.
- **One button to begin with: Add person.** Their phones and PCs then come by themselves. What our app does not run on, like an iPhone or a router, is behind the three dots beside it.
- **In the Android app an invitation leaves the password alone.** Only when it is opened in a browser there is a new one.
- **The Android app begins with an empty page:** the logo and one button. *Enter it by hand* is below it, for a phone whose camera does not work. It asks for the camera only when you scan, looks for
  the code on the phone itself, and keeps no picture.
- **The Android app looks more like the one for Windows,** with the same logo, also as its icon.
- **Gone from the Android app: setting it up with a WireGuard file.** A phone that was set up with one stays as it is. For an iPhone and everything else the web page still has the file and the
  code for the WireGuard app.
- **Set up mail right where you invite somebody,** also from *Invite by mail or link*: the link that you just made stays.

## 4.11.1 (2026-12-29)

**All apps and the server have the same number from now on,** and come out together, on [one page](https://github.com/mrzta/opsdesk-vpn/releases/latest). A new version of one of
them is a new version of all, also when nothing else is different in it.

- **Android: paste your invitation link and this phone is connected,** as on Ubuntu. Or press the link on the page of your invitation: the app opens with the server and your name
  filled in, and you only type the password.
- **Windows and Ubuntu** are the same as 4.11.0. On the server only the links to the apps are different.

## 4.11.0 (2026-12-29)

**New: the app for Ubuntu,** 26.04 or newer, as a snap. Nothing is different on the server and in the apps for Windows and Android.

- **Paste your invitation link and this PC is connected,** or type the server, your name and your password. The preview of before made no connection; this one does.
- **It uses the WireGuard that is part of Linux,** and connects again by itself when the PC starts. While the VPN is on nothing goes past it, also when it drops, the app is
  updated or its service crashes. Only while the PC is starting traffic can still go out without it.
- **Share the network this PC is on,** as on Windows: a printer or a disk at home, from anywhere in the VPN, once you allowed it on the web page.
- **Not there yet:** connecting with a file or a code. The snap is not in Ubuntu's store yet, so new versions do not install themselves.

## 4.10.0 (2026-12-29)

**Only the server needs this one, and nothing is different after the update:** every rule is off until you choose one.

- **Choose what a device may reach.** At a device or a person, press the three dots and *What it may reach*: nothing else than the internet and the exit nodes, the devices of the same person,
  the ones that you pick, or everything. A rule for a person counts for all their devices, also new ones; a rule for a single device goes before it.
- **For guests:** when you add a device you can say whose it is and what it may reach, and the window of a one-time link says what that link gives away, before you send it.
- **The server keeps to it,** in its firewall, so nobody gets around it on their own device. The networks that a PC shares follow the rule, and so does the network the server is in.
- **Names too:** a device with a rule does not learn what the devices are called that it may not reach, and its app is not told that they are there.
- **Without a rule** the switch *All devices reach each other* counts, as before. If you go back to an older version, the rules do not count there.

## 4.9.0 (2026-12-29)

**Only the server needs this one.** The apps are the same, with the new address of the project in them.

- **News by mail.** Under *Settings* on the web page you can set up a mail account of yours. The server then tells you when an exit node is gone or back, a device was added or its time is
  up, somebody signed in to the page, or a new version is out. You choose which: at first it is none. The account is kept only when a test mail really went out, and always encrypted.
- **Invitation links for people.** At a person, press the three dots and *Invitation link*. It works once, for as long as you choose, and shows them the server, their name and a new password.
  Copy the link, or let the server send it by mail. The password is made when the link is opened, so it is in no mail.
- **The one-time link of a device** can go out by mail too.
- **Safer releases:** nothing is published before every test has passed, also the one that starts a real server; the newest server image is put in place last, and is the very one that ran in the tests.
- **The installer always fits the version it installs:** it takes its files out of that version, no longer from the newest state of the project.
- The project is now at `github.com/mrzta/opsdesk-vpn`. Everything that is installed finds its updates as before.

## 4.8.1 (2026-12-29)

**Update the server first, then the apps.**

- **You choose what the names of your devices end in,** on the web page under *Settings*: a domain or subdomain of yours, like `vpn.example.com`, or one that only exists with you.
  Nothing is assumed: until you choose one there are no names, also not the `.internal` of version 4.8.0.
- **With a domain of yours** the server answers only the exact names of your devices; everything else in it is asked in the public DNS as before. The page shows when a
  device has the name of a public record, and no device can take the name of the server itself.
- **A PC asks once** before it uses names in a domain that also exists on the internet, so that no server can move a website unseen.
- **Block lists:** add any list by its address, change or remove it, and say which domains are never blocked. A list that can't be used is not taken.

## 4.8.0 (2026-12-29)

**Update the server first, then the apps.** Devices that are connected stay connected.

- **Your devices have names.** Type `lenovo.internal` instead of an address, for example in Remote Desktop. The name comes from what the device is called on the web page.
- **It works with an exit node too.** The Windows app writes the names of your other devices into Windows' hosts file while the VPN is on, so nobody is asked for them. It takes
  only names that end in `.internal`, for addresses of private networks, and removes them again on Disconnect, Quit and uninstalling.
- **Names for things without the app:** on the web page, under *Settings*, give the printer in a shared network a name, like `printer.internal`.
- **The devices of one person reach each other.** Until now that was off, or on for everybody. Devices of different people still don't, unless you switch that on.
- **No false alarm while the exit node changes.** The Windows app said "Exit nodes not available" with a line of program text for some seconds, although the change had worked.
- **Your devices** in both apps lists them, to copy. On a phone that goes straight to an exit node it gives the addresses: other apps on it can't know the names there.
- **Share the network a PC is on.** In the Windows app press **This network (LAN)** and switch it on; then you allow it on the server's web page, for that person's own
  devices or for everybody. Your phone then reaches the printer or the disk at home from anywhere, also while it uses an exit node.
- **Only that network opens, and only while the PC is on it.** Nobody gets to the PC itself, to its other networks or to the internet through it, and on another Wi-Fi
  the sharing pauses by itself, even when that has the same addresses.
- **The front page of the Windows app shows the network this PC is on,** like 192.168.1.0/24, and whether it is shared.
- **The Android app has the look of the Windows app,** light or dark like your phone.
- **No old Windows boxes any more:** what the app says or asks is a part of its window, with buttons that say what they do. Choosing another exit node asks nothing.

## 4.6.0 (2026-12-29)

- **The Windows app has a new window, in WinUI 3,** like the other OpsDesk apps: light or dark like your Windows, and smaller on the screen. It connects,
  disconnects and chooses the exit node, as before. The VPN and its protection are the same.
- **Everything is in one window.** Questions, like the one before an old VPN is replaced, are a page of it now.
- **The update is at the top, beside the version,** on every page.
- **It no longer needs Microsoft Edge WebView2.** What it needs comes with it: the download is 24 MB, and the window takes about 65 MB.
- **When the window has a fault, the reason is in the app's log,** and a click on the icon opens it again. The VPN is not affected.
- **Every version is also tried as an update** over the one before, while that one is open and connected.

## 4.5.1 (2026-12-29)

- **The web page has a new look and an overview:** a menu on the left, what the server is doing now at the top, every person with their devices, and the exit nodes
  beside them. Light or dark, like your system, also on a phone. The sign-in looks the same.
- **Route all here:** one button sends every device through an exit node, or back through your server.
- **Your server was set up again at the same address?** The Windows app says **Sign in again** and takes you there. It asked to compare a certificate and
  then for a token, and never connected.
- **After signing in again nothing of the server before is left.** The app kept using its old sign-in there.
- **Setting up two-factor:** the QR code is square, where it was squashed, and the page stands in the middle, like the sign-in.

## 4.5.0 (2026-12-29)

**Update the server first, then the apps.** Devices that are connected stay connected.

- **Sign in to the apps with a server, a name and a password.** No link to paste, no code to compare. You make the logins on the server's web page, under *People*: the
  server makes up the password and shows it once. Switch somebody off, or remove them, and all their devices end at once. Your own account works on the web page only.
- **The password is never sent, and nobody can sit in between.** App and server prove to each other that they know it, for the certificate that the app sees.
- **The apps connect, disconnect and choose the exit node. Everything else is on the web page,** which the apps open in your browser. The page that was built into them
  is gone, and with it about 7,000 lines of code.
- **Your own account needs two-factor.** The next time you sign in, the page asks you to set it up, and opens nothing before that.
- **The same PC or phone gets its own device back,** also after the app was installed again. Before, a second one with a number behind its name appeared.
- **The installer's link is short and holds no key any more.** Open it in your browser. The server makes no "first device" by itself now.
- **Sign out** switches the VPN off and deletes this PC's or phone's connection, for another server or another person.
- **Uninstalling the Windows app switches the VPN off, and offers to remove the connection too.** What was kept started by itself after a new installation and held the
  internet back, also for a server that was gone by then.
- **A server that does not answer is called that after 15 seconds,** and one that dies while you are connected within half a minute instead of three. A button
  disconnects and goes on to another server. The old connection is kept until the new one answers.
- **For the page off the internet** there is only `WEB_IP=127.0.0.1` now, once your devices are connected; `OPSDESK_PRIVATE` is gone.
- **This version of the phone app was tried installed,** against two real servers: a wrong password, a server that dies, another server, signing out and in again.

## 4.4.2 (2026-12-29)

- **Quit really quits, on Windows.** "Quit" at the icon next to the clock left the VPN on, with its adapter, its DNS servers and, with a dead server, the
  internet on hold. Now it disconnects as well and gives the PC its own internet back. While the VPN is on nothing changes: a server that dies or an app
  that crashes still lets nothing past.
- **The app's version and its update are on the front page,** on Windows and on Android, also while no server answers. New versions come from GitHub.
- **Type your server's name, sign in, and the VPN is on.** The Windows app makes the device for this PC itself, as the phone does. The first time it
  shows your server's check code.
- **One box to connect a PC:** your server's link or its name. The WireGuard file and the one-time code are under "Other ways to connect".
- **With a VPN set up, the Windows app opens on the VPN page.** It opened on "Connect this PC", as if there was none.
- **The menu at the icon next to the clock** offers the update too, and "Disconnect", where it meant deleting the sign-in, is called "Sign out".
- **Every version is tried installed on a real Windows before it is published:** connecting, a server that dies, a crash, Quit, another server, uninstalling.
- **A dead server's address goes in every case** once a new server's file works; the window could keep looking for the old one.
- **When the server's page does not answer inside the VPN,** the app says that this is why nothing goes out, and which button helps.

## 4.4.1 (2026-12-29)

**For Windows: from an old server to a new one, also when the old one is dead.**

- **Choosing the WireGuard file of another server works on a PC that has a VPN already.** The app never tried the new server: it waited a minute for the old
  one, said "The server did not answer", and deleted the old connection. Now it asks whether the new one may take its place.
- **The old connection is kept until the new server answers.** If it does not, everything is back as it was, with its exit node, on or off. That
  goes for a new server's link too.
- **Once the new server answers, the old one is forgotten,** also its address in the app, which then opens the new server's page by itself.

## 4.4.0 (2026-12-28)

**Update the server first, then the apps.** People from outside looked for leaks and tried it as beginners; what they found is fixed.

- **With a Private Internet Access exit node, nothing goes through your server any more, not even in the first seconds.** The apps wait with the
  internet closed until the exit node is there, and say what they wait for. Your server locks such a device out as well, also when you choose the exit node
  on the page, and also after a backup came back.
- **On Windows the protection also holds while the PC shuts down and while the app updates itself.** The update to 4.4.0 is still done by the old version:
  do not use the internet during that minute. Your server can't make less of your traffic use the VPN without asking you, and "Protected" is only said
  when names are protected too.
- **A first connection that fails no longer takes your internet away.** The VPN goes off again, and the app names the port to open.
- **The apps say plainly who sees your traffic,** and Windows shows which address websites see.
- **Setting up is written for people who only have a new server:** the README, the installer and the apps say what to do next. The installer shows a check code to
  compare on your phone, and the Windows app asks about it when you type an address instead of pasting the link.
- **"Your server" can be chosen in the Windows window again** while an exit node is in use.
- **The icon next to the clock shows whether the VPN is on,** not whether the server answers.
- **A WireGuard file that lists all traffic in many pieces counts as all traffic,** and on Windows a file without a DNS server no longer lets names out to your
  router: add a DNS line.
- **"Devices reach each other" and "Access to the server's network" are really off when they are off.** Before, an ordinary installation in Docker let both
  through all the same. If your devices should reach each other, or the printer beside a server at home, switch it on.
- **Strangers can't knock the server over any more** with big or many requests, wrong passwords sent all at once, or a log that never stops growing.
- **A backup can't bring commands along that would run on your server,** and it can be restored in Settings, also on a rented server. Before a backup goes out or
  comes in, OpsDesk asks again who you are.
- **An update that does not start goes back to the version from before.**
- **The apps no longer send their log to your server.** It stays on the device; on Android "Copy diagnostics" has it.
- **Gone, because no page and no app could reach it:** internal names, own domains with their certificates, the collection of logs, and device limits. A trusted
  certificate still works through your own reverse proxy.

## 4.3.0 (2026-12-28)

- **The server is one Go program now.** It does the same with much less: the download is 42 MB instead of 73, it uses about 100 MB of memory, and a
  restart takes 5 seconds. Update as always; your devices, keys, exits and settings stay, and you can go back to 4.2.0.
- **A renewed certificate no longer restarts the server.**
- **A damaged list of exit nodes lets nobody out.** The server now says so instead of taking it as "no exits".
- **"This server uses its own DNS" works in Docker.** It never could before.
- **Setting up:** the installer offers to install Docker, says what to do when a port is taken or the processor does not fit, and gives a server at
  Amazon, Google, Oracle or Azure a link that opens. The first PC sends everything through the VPN.
- **Settings shows where and when each browser signed in.**

## 4.2.0 (2026-12-28)

**Update the server first, then the apps.**

- **Your server no longer sees where your traffic goes.** When you choose a Private Internet Access exit node in the Windows or Android app,
  that device connects straight to it. Your server only makes the device's key known there; internet traffic and names never pass it.
- **A device with an exit node never goes out through your server by accident.** Just after the server started, and for as long as an exit
  node's connection could not be made, such a device used your server's internet instead. Now it gets none until its exit is there.
- **While that exit node does not answer, nothing goes out** and the app connects again by itself. Disconnect gives the normal internet back.
- **On Windows, nothing gets past the VPN while it is on,** with or without the kill switch. Before, a connection that was already open, or a
  program that picks your normal network card, could go around it. The kill switch now also closes the network at home (printers and so on).
- **Check for leaks** on Windows now also tries to get out over your normal network card.
- **The Windows app opens on its own VPN screen:** one round on/off button, the exit node and protection. The admin pages are behind **Manage
  the server**, with a bar on top that takes you back.
- **The Windows app finds updates by itself again.** It looks every hour instead of once a day, and asks GitHub when your server cannot be
  reached, so a broken connection no longer keeps the fix away.
- **No sign-in to choose an exit node.** A device on the VPN chooses its own, and only its own, in both apps.
- What still goes through your server, and says so in the app: **Your server** as the exit, an exit node from a WireGuard file, and any
  device that uses the plain WireGuard app.
- On Android, other apps cannot reach your home network while the phone is connected straight to an exit node. On Windows they can.

## 4.1.1 (2026-12-28)

- **A device can no longer turn itself off on the server.** The switch in the device list cut off the PC it was used on: no VPN, no names, and no
  page left to turn it on again. It now points to Disconnect instead. For any other device it asks first and says what it does.
- **Removing the device you are using, and changing the server's address or port,** warn that the VPN can stop.
- **The Windows app says when your server does not answer,** and that Disconnect gives the normal internet back. The page has a button to the VPN
  page while it loads or cannot be reached.
- **The VPN service's log** has every Connect and Disconnect.

## 4.1.0 (2026-12-28)

- **You can turn the web interface off,** in Settings. Browsers then get no page and no sign-in form. The Windows and Android apps need
  none of it: they sign in and do everything by themselves. **Update the Windows app first:** older ones look for the sign-in page.
- **The Windows app no longer sends you to a browser.** Everything opens in its own window, or its sign-in does.
- **Signing out works inside the apps.** It used to open a page of the server.

## 4.0.1 (2026-12-28)

- **The Windows app finds your server by itself.** When the VPN is on, it opens the server at the other end. It no longer asks for an
  address that the connection already knows.
- **A new first screen** for a PC with no VPN yet: the way your traffic goes, one box, and buttons for a WireGuard file or a one-time code.

## 4.0.0 (2026-12-28)

This version is only the VPN. **Before you update a server, export the passwords you keep in OpsDesk and arrange your backups somewhere
else:** both features are gone, and so are the others in the list below. What they saved stays on the server's disk, but nothing opens it.

- **One simple page.** Your devices with their live traffic, your exit nodes, and a Settings window. The Windows and Android apps show the same page.
- **Exit nodes stay:** Private Internet Access with your own account, or the WireGuard file of any other provider or server. Servers you linked
  as an exit node keep working; new ones are added with a WireGuard file.
- **Gone from the server:** looking after servers, Docker and Proxmox, updates of other machines, the terminal, files, shared folders, backups,
  passwords, the security check-up, sites online, service checks, alerts, Activity and Ask. A site you put online is no longer reachable.
- **Gone from the Windows app:** letting OpsDesk manage the PC, Windows updates, alert notices and colour schemes. It is now the VPN, the exit node,
  protection and the page.
- **Gone from the Android app:** alert notifications and the screens for all of the above. The VPN page, exit nodes, widget and tile stay.
- **A WireGuard file is enough.** The Windows app says the VPN is on as soon as your file connects. It no longer stops at two empty boxes for a
  server address and a token; signing in to a server is a button for later.
- Internal names, own domains and their certificates keep working. They have no button any more, only the API.
- **Install this version by hand once** if your app does not update itself: the apps may be signed with new keys. On Android, remove the old
  app first if the phone refuses the new one.

Older versions: see this file's history on GitHub.
