# Changelog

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

## 3.3.0 (2026-12-28)

- **Everything it is built with is at its newest version,** which also fixes the known security problems in the Windows app's
  `golang.org/x/crypto`.
- **A new server's code works on a PC that already has a VPN.** The Windows app asks whether the new one may replace it. Before, it
  said "Remove it first", and there was no way to do that.
- **Setting up a new server is one link.** The installer prints it, and you paste it into the Windows app (or open it in a browser):
  create your account, and the app offers to turn on the VPN.
- **The web page of a server with a public address opens on that address,** behind HTTPS and your account. Before, it only opened on
  the server itself. A server that has an account already is not changed; `OPSDESK_PRIVATE=1` for the installer, or
  `WEB_IP=127.0.0.1` in `.env`, keeps the page closed.
- **Windows app:** the first screen is one box for the link or an address. An IP address or a name is enough, without `https://` or
  the port. The certificate a server made itself is remembered the first time; the app only asks when it changes.
- **Behind your own reverse proxy:** name it in `OPSDESK_TRUSTED_PROXY`, and OpsDesk sees each visitor's own address.
- **New servers make a certificate for 20 years,** instead of a bit over two.
- **A public VPN as an exit node.** Sign in to Private Internet Access with your own account and choose a place, or use the
  WireGuard file of another provider (Mullvad, Proton and others). Your server connects to it, and it appears next to your
  other exit nodes for every device; nothing is installed on the devices. If it drops, those devices have no internet until
  OpsDesk has connected it again, or use this server meanwhile if you chose that. Under Network, VPN, Exit nodes.
- **A new server on the internet: one code, and your PC is in.** The installer makes the VPN and shows one code. Paste it
  into the Windows app and you are connected; the app then opens OpsDesk, where you create your account. No SSH tunnel, no
  file to copy, no setup link.
- **Windows app:** its window now opens a new server that still has its own certificate, once you have accepted that
  certificate. Before, it stopped with "not trusted".

### Shared folders between servers

- When OpsDesk installs file sharing on a server, it listens on the VPN address only. On a server with a public address and no firewall it could be reached from the internet before, although only the chosen server could open the folder. File sharing that was already set up is left as it is.

### Devices

- Remove stands out in the warning color in the list under a device's Settings.

### Backups

- Adding a backup goes step by step: what, which folders, where and when, and a last look before saving.
- OpsDesk looks at the server and suggests which folders to back up, with their size. Settings, personal files, scripts, websites and the data of Docker apps are ticked. Docker's own storage, logs, caches and the backups themselves are left out.
- A folder with a database at work in it is not ticked, and says why. One click makes a Docker stack backup of that app instead, which stops it briefly so the copy is good.
- A place on the same disk as the folders cannot be chosen, and it says so when the first copy may not fit.
- A backup that still has the whole server (/) as its folder opens at the folders, with the suggestions ticked.

### Removing a machine

- Messages about a machine go away on Home as soon as it is removed. They could stay for up to 30 seconds.

### Machines deleted in Proxmox

- OpsDesk notices when a machine was deleted in Proxmox, also outside OpsDesk, and says so on Home, under Updates and on the machine's page. It only said "Check failed" before.
- A Remove button is right there, on the website, in the Windows app and in the Android app: it takes the machine off the managed list and deletes its VPN profile, after typing its name.

### Deleting a machine in Proxmox

- The delete window has a tick box to remove the machine from OpsDesk and the VPN as well, once Proxmox has deleted it. Without the tick it stays listed, as before.

### Updates

- The top of the page says when a machine could not be checked. It said "Everything is up to date" next to a failed check.

### Proxmox

- The server OpsDesk runs on can be given more memory. Every change was refused as "cannot lower memory", also when it was more.
- Giving it nearly all the memory of the Proxmox host is refused with the most it can have, because it might not start again.

### Signing in

- A sign-in screen that was left open for a long time works again. It kept saying "This sign-in page is out of date" until the app was closed; now it renews itself and signs you in at once.

### Backups

- Choosing the whole server (/) as a folder is refused at once, with what to choose instead. It could be saved before, and then every backup failed.
- A new backup without copies says "No copies yet" instead of showing an error about missing tools.

### The phone's home page

- The home page of the Android app is now just the Overview. The Live traffic page, the traffic drawing and "Play the day" are gone there; the website and the Windows app keep them.

### Bug hunt, part 5: updates of your servers

- Changing a server's update rule during a pause keeps the pause. It used to switch automatic updates back on.
- After a pause, the server that OpsDesk runs on still never updates Docker or restarts by itself.
- When the containers of a stack cannot be started after downloading, the update stays offered and can be tried again.
- Servers that update themselves are left out of "Update all", as their page says.
- A rule that could not be saved on the server is no longer shown as saved.
- Update windows and planned restarts keep their time when the clocks change.
- A Windows PC's new Windows version is noticed, so its known vulnerabilities match, and restarting OpsDesk no longer marks a running Windows update as failed.
- A key pasted to add a server is deleted at once, also when adding it fails.

### Bug hunt, part 4: DNS and the VPN

- When the server's own DNS service stops by itself, it is started again within half a minute.
- Server settings that could not be saved are no longer used until the next restart.
- A device with a search domain in its settings is no longer called out of date, and keeps that domain when its DNS is changed.
- An internal name or domain that could not be applied is put back as it was, instead of being shown as saved.
- Ad blocking: turning it off during a pause ends the pause, and the site check knows about pauses.
- DNS pages show what you just changed at once. A sign that sites could not be put online reaches the log.
- Devices: "Allow LAN access" is not offered where it changes nothing.

### Backups

- A new Backups page keeps encrypted copies of Docker stacks, chosen folders on your Linux servers and OpsDesk itself on a different machine. Nothing is backed up until you add a backup.
- Restore a whole copy or single files from the same page, into a new folder or back in place. A copy is test-restored every week, and you get an alert when a backup fails or is late.
- It is in the website, the Windows app and the Android app (under More).

### Bug hunt, part 3: signing in and stacks

- Windows app: a PC can finish joining the VPN, and keeps its connection to OpsDesk, when OpsDesk has its own web address.
- Signing in: cancelling the setup of two-factor sign-in can no longer switch it off when it was confirmed at the same moment, and an app with a valid connection is not held up by failed tries from the same address.
- Creating a connected app says that the limit is reached before it uses up your code.
- Self-healing: "Try it now" that fails no longer reports that all is fine again, and a stack you stopped yourself stays stopped after you change its file.
- Stacks: Restart leaves setup containers that have finished alone, and editing a stack that did not start keeps its settings.
- Docker Hub: cleaning up old tags removes every tag it says it removes. A registry page with more than 30 repositories says that it shows the first 30.
- Service checks: changing a paused check no longer reports it as down.

### Bug hunt, part 2: all of OpsDesk

- Selecting hundreds of files or DNS records and deleting, moving or changing them works. It was refused as too large.
- Resetting the password without naming the user keeps your user name, two-factor sign-in and passkeys.
- An exit node that was switched off and on again comes back by itself, also after OpsDesk restarted in between.
- An alert that could not be sent is tried again for a day, only where it failed.
- AI: private keys in logs are removed before anything is sent, and a button pressed twice does its work once.
- Security: a vulnerability is no longer hidden because another package with it is unimportant, and Ubuntu packages are no longer counted as not covered.
- Files: two files with the same name from different folders both arrive when copied to a bucket.
- Invite links stop working when their device expires, and connections of a removed device end with it. A failed save is no longer shown as done.
- When the server's public address changes, the DNS records OpsDesk made for your sites follow it.
- A full disk no longer closes the pages that can free space.
- Logs show no gap after a tab was hidden, a terminal open in two tabs stays in one of them, and many open tabs no longer disconnect each other.
- Windows app: Disconnect works while the VPN's key is being changed, and a shutdown asked from OpsDesk can be cancelled like a restart.
- Windows app: the VPN page fits narrow and zoomed windows, the window keeps its size on a second screen, "Download profile" downloads, and "Try again" keeps the page you were on.
- Windows app: a server that is away for a moment no longer counts as signed in, and notifications about several alerts disappear with them.
- Android app: updates need less memory and stop when Android says so, and the VPN starts more reliably after an update of the app.

### Bug hunt, part 1: the vault and restarts

- Passwords: when another device changed the vault, OpsDesk says so again and offers "Merge & save". It said that the server was not answering.
- Passwords: "Merge & save" never turns "Move to Recycle Bin" into a permanent delete, and emptying the Recycle Bin only removes what you saw.
- Passwords: changes you discard stay discarded, a password cannot be saved into a deleted folder, and a second change no longer replaces one that waits to be merged.
- Passwords: a custom field with a name that is taken is refused instead of lost, and OpsDesk asks before you leave the page with unsaved changes.
- Updates: a weekday restart you cancel stays cancelled that day, and "Restart now" replaces a restart planned for later.
- Updates: Update all no longer restarts the machine that OpsDesk itself runs on, nor a server whose update failed.
- Updates: in a rollout with a first group, restarts wait for update pauses and each server's update window too. "Start Update all" in an alert installs security updates only, and cannot replace a rollout that is under way.
- When GitHub does not answer, OpsDesk waits ten minutes before it asks again. A version that did not reach GitHub is sent again.
- Close on the Add page goes to the right place after using Back.

### Getting ready for GitHub

- The front page of the source now shows what OpsDesk VPN is, with pictures. Example data no longer uses the names and addresses of a real network.
- OpsDesk VPN is on GitHub: github.com/mrzta/opsdesk, with the apps under Releases, the server image under Packages and a demo that opens in the browser.
- OpsDesk for Windows, the app from the Microsoft Store, can be downloaded from GitHub as one file to install.
- The website's downloads and links go to GitHub, also those of OpsDesk for Windows.
- Every new version now goes to GitHub by itself, and the server, the Windows app and the Android app look for updates there.
- Updated three bundled libraries with known weaknesses. The one for vault files was never used: the browser reads them itself.
- The licence says it plainly: the source is open to read, but not to copy.

### The website

- opsdesk.tools now describes OpsDesk VPN as it is: the server, the Windows app, the Android app and the website, with download buttons that always give the newest version.

### One log for everything

- Activity has a new tab, Logs: errors and important events from the server, the website, the Windows app and the Android app in one list. Choose an app, a device or only problems, or search.
- It all stays on your own server: the last 30 days, at most 100,000 lines. Passwords, keys, tokens and one-time links are hidden before a line is kept.
- The server's errors are no longer lost when OpsDesk updates itself.
- The Android app sends when the VPN went on or off and why, exit node changes, updates, sign-ins and crashes. It never wakes the phone for it.
- The Windows app sends its own log once a minute, and later when the server can't be reached. It needs a connection that may switch the exit node or manage the PC; one that may only look sends nothing.

### Security on a phone

- Security opens with a plain list. What you pick gets the page to itself, and Back returns to the list. The same for Signing in.
- Blocked addresses: two short lines for each address. Press one for Unblock, Who is this? and Copy. This is also how it looks on the phone website and in a narrow window.
- Fix first says which server each problem is on, with one small button beside it.
- The servers have their own group in the list, and each machine with CrowdSec shows whether it is blocking.

### Devices

- A device's files stay closed until you press Open files. Before, they opened by themselves every time you opened a device. The same in the website, the Windows app and the Android app.

### The Android app opens like a VPN app

- The first page is the VPN: one big round button to connect and disconnect, and under it where your traffic goes out, the speed and what websites see. A line shows when something needs attention.
- Tap "Going out through" for the exit nodes: your own server first, then each exit node and whether it answers. It also says what happens when the chosen one stops answering.
- Android Auto works while the VPN is on. Only Android Auto goes around the VPN, all other apps stay in it. The switch is in Settings, This phone. When Android's own "Block connections without VPN" is on, that can still stop it.
- The bar at the bottom has VPN, Devices, Docker, Updates and More. The old Home is Overview, first in More.
- Protection, the check for leaks and setting up the VPN are under "Protection and settings" on the first page. The app lock, passkey, app updates, notifications and Sign out are in Settings, This phone.

### One version number, and two faults fixed

- The Android app now has the same version number as the server and the Windows app. Phones with 1.3.0 update to it by themselves.
- Android: a VPN file you pick is kept while the app is locked, so you no longer have to pick it again.
- Exit nodes: when changing an exit node or a linked server fails halfway, everything goes back to how it was. It could stay partly changed.

### The Android app is easier to find your way in

- "This phone", App and server starts with your account: the server, who is signed in, Sign out, and the passkey. When a passkey cannot be added yet, it says why and has a button that helps.
- Devices starts with the list: search and sort share one line and the filters another. Adding a device has its choices in one row.
- Proxmox on a phone: the names of the columns are back, buttons are big enough for a finger, and the firewall and disks say when something was saved. In the website and the Windows app too, the warning before a risky change now looks like one.
- Messages in Docker, stacks and updates stay in sight while you scroll. Save stays in reach in the text editor of Files.
- Back closes the search or the window on top first. It used to change the page behind it, or close the app.
- A VPN file is no longer lost when Android ends the app while you choose it, and the exit list can be closed while it loads.
- After setting the phone up again you can choose an exit node at once. An old error used to block the list.
- A slow answer no longer puts an old exit node back in the list, and Update can't install twice.
- Behind the lock the pages can't read or write the clipboard any more; a copied password is still cleared in time.
- When something can't be read, it says so with Try again, instead of loading forever. Proxmox no longer says that a firewall is off when it could not be read.
- Docker's row menus can't start the same thing twice, and More and Terminal in it open the right page after quick taps.
- The Quick Settings tile says "No answer" when the server does not answer.
- The Android app no longer says that Windows notifications are off.
- OpsDesk VPN for Android 3.2.67 has all of this.

### The Android app does what the website and the Windows app do

- OpsDesk VPN for Android 1.2.0 has the screens of the Windows app, made for a phone: Home, devices, Docker, updates, security, network, files, passwords, Proxmox, history and settings.
- Choose the exit node of the phone under "This phone", from the widget, or from the menu on the app's icon. The phone fetches its new settings and connects again by itself.
- A widget for the home screen, notifications for new alerts with a button to mute them, a check for leaks, and diagnostics to copy or share.
- Open the app with your fingerprint or face, if you want: it asks once after you sign in, and the switch is under "This phone", App and server. The VPN, the tile and the widget's button work without it.
- Sign in with a passkey, by fingerprint or face, without password and code. The key stays on the phone. It needs a server address with a name and a certificate Android trusts, such as one from Let's Encrypt.
- Share files from another app into Files, upload a folder (Android 17), and open or share what you downloaded.
- The VPN comes back after a restart or an update of the app, and never takes the connection from another VPN app you started.

### Small additions on the website and in the Windows app

- Alerts settings in the Windows app have the mail server's encryption, how often an alert repeats, and alerts for one device or a full disk. They were only on the website.
- Docker stacks have a Restart button, public DNS records have Duplicate, and connected apps can be revoked all at once.
- Deleting for good in Passwords asks first in the Windows app; there the button did nothing.

### The Android app connects by itself, and updates itself

- "VPN on this phone" connects the phone from OpsDesk VPN for Android, without the WireGuard app: add the phone as a new device, or use one you already made for it. It also has a
  Quick Settings tile, works without signing in, and comes back after the phone restarts.
- From version 1.1.0 on, the Android app installs its own new versions from the release page while you are not using it. Allow it once; 1.1.0 itself is installed by hand.
- The Android app no longer closes when a device is called `vpn`, `title` or `none`.

### On a computer, the website has the same pages as the Windows app

- The menu is down the left side, and lists open what you pick right beside them. Docker shows a stack's images, containers and buttons next to the list; Devices, Updates, Security, Activity and Settings show far more at once.
- Phones and tablets keep their own layout, and Home is as it was. Signing out, the terminal and the Daily and Admin switch are still there.
- Proxmox has its own place in the menu, under Devices, on the website and in the Windows app. It shows when you have a Proxmox server.
- Docker in a narrow window no longer draws the list and the stack over each other, also in the Windows app.

### Proxmox: containers and VMs managed from start to end

- Settings, disks, firewall and every option at creation, with forms that build themselves from what your Proxmox server says it can do. A setting that a Proxmox update adds shows up by itself.
- Move a disk to another storage, detach or delete it, turn a guest into a template, move it to another server of the cluster, and regenerate cloud-init.
- Settings that can run programs on the Proxmox server are shown but locked. Giving a guest a folder or device of the server, or full rights, warns first. Deleting asks for the name.
- The guest OpsDesk itself runs in cannot lose its disks or network, be moved, or be made a template.

### Faults found in a look over the whole web interface

- Files: a file you edit or replace keeps its owner and permissions. When a server does not allow that, the file is saved and you are told what could not be kept. Saving over a link changes the file it leads to, and is refused when that is outside the open folder.
- Files: a tap outside the text editor no longer throws your changes away. The folder list is easier to use by finger.
- Domains: when somebody else changed a public record while you were editing it, Save keeps their change. The window says exactly what will be sent.
- Updates: "Pause saved" names the servers that could not be paused yet, and Schedule keeps showing them. "Check all" checks every server and names those that failed. While updates are paused, one box takes your reason for every button. A restart can only be cancelled when one is planned.
- Docker: a new stack that does not start stays open with what you typed, so you can fix it and try again. A stack that keeps crashing can be stopped. Restarting two containers no longer unlocks the first one early.
- Home counts only the stacks that really run.
- Proxmox: Restore says when a backup storage could not be read, in place of "No backups". Saving one part of the hardware leaves what you typed in the others.
- VPN: the DNS warning says what is wrong, and "Moving the server" says when its settings could not be read.
- VPN > LAN cannot be saved while it overlaps the VPN's own addresses.
- Adding a server through a public address says so when the address was saved but joining failed. Domains says when Online could not be read. Forget on the devices map asks first.
- On a phone: a row of tabs that is wider than the screen fades at the edge that has more. The Proxmox list fits, titles under "Needs attention" are shown whole, and Activity says each thing once.

### Every page is laid out the same way

- Every page starts with its name from the menu, one line that says how things are, the page's buttons at the right, and then its tabs. Titles, tabs and edges are in the same place everywhere, on the website and in the Windows app.
- Updates and Security in the Windows app have a title. Devices has List, Map and Proxmox as tabs on both sides.
- Domains shows two groups: **Private** (only devices on your VPN can open these names) and **Public** (everyone on the internet can look these up). A name that is both is in both. Add asks what you want to do: give a machine a private name, add a public DNS record, put an app on the internet, or add another domain. Making a private domain with the name of a public one warns first, and offers a part of it instead.
- DNS: each Save button is under the box it saves.

### A machine's Health page says what is using the CPU

- High CPU, load or memory is shown with the programs that cause it, and the Docker container each one runs in. An alert message names them too.
- "Busiest programs" shows what is busy now. It used to show each program's average since the server started, so a program that had just become busy looked idle.
- The page is read from top to bottom: what needs attention, the figures now, busiest programs, the last 24 hours, disks, services. Nothing hides behind a list any more.
- In the Windows app a machine has one More menu instead of two, and no Updates tab: updates for every machine are under Updates in the menu.

### Files: machines and cloud storage each have their own tab

- Files opens with two tabs. Machines has one line per computer, with its free space, and says when one cannot be opened. Cloud storage has your S3 stores with their buckets right under them.
- An SFTP connection to a machine that is already in the list is a link on that machine's line, when its address says it is the same one.
- The folder list beside your files has the same two groups.

### Windows notifications that say what is going on

- Several problems at once are named in the notification. It used to say only "3 new alerts".
- The Windows app tells you when this PC's VPN drops, when the kill switch keeps the PC offline because of it, and when it is back; each takes the place of the one before.
- A notification leaves the action centre when its problem is over.
- Updates, uploads, copies and other work that took a while are reported when they end and the window is not in front.
- If Windows has notifications switched off for the app, Settings says so, with a button to Windows' own settings.

### Blocked addresses, all machines on one page

- Security, Blocked addresses shows every machine with CrowdSec together, one line per address, in plain words. It used to show one machine at a time and the same attacker once per alert.
- Addresses that are still trying but not blocked come first, with a Block button: CrowdSec only reports some kinds of attack. An address can be blocked on every machine at once.
- One field finds an address in the lists, or asks every machine about it. In the Windows app and on the website.

### Pick from Passwords, wherever a key is asked for

- Fields for another service's key or password have a "Pick from Passwords" link: Cloudflare keys, the AI key, container registries, file storage and SFTP, and alert destinations. It used to be there only for a stack's settings.
- Only the value you pick leaves the vault; the rest stays locked. On the website and in the Windows app.

### The QR code is where its tab says it is

- A device's "VPN and QR code" page opens on the QR code, in the Windows app and on the website. In the app it was one more click away, behind "Profile and QR code".
- Docker in the Windows app shows the machine of every stack and container in its own column, also when the name is long.
- The device page in the Windows app no longer scrolls when everything fits.

### The Windows app opens on its sign-in page

- When you are signed out, the Windows app opens on its sign-in page. It used to show only the VPN page with a small "Sign in" button, as if the rest of the app was gone.

### OpsDesk VPN for Android

- A small Android app: sign in (two-factor too), see whether the VPN is up and how many devices are connected, and turn each device's VPN access on or off. It asks before turning
  one off, and says so when it is the phone you are holding. Download the APK from the release page (`android-v...`); see `android/README.md`.

### The Windows app stands on its own

- Once you have signed in, the app always opens with its own menu and screens. A server that is slow, away or answers differently never swaps them for the VPN page any more; the screens
  say what cannot be read and go on when the server answers. With the VPN off it opens with Connect beside the menu.
- An update installs by itself only when the app's window is closed and nobody has used the PC for three minutes. Press Update and it installs at once. If the window was open, it opens again.
- The app asks the server for its devices once at the start instead of many times.

### The Windows app finds the server again

- The Windows app said "There is no OpsDesk server at that address" and showed only its VPN page, because the sign-in page had a new heading. The heading is back.

### A VPN first, and a menu of places

- Home opens with "Your VPN is on" and how many devices are connected, at once instead of after a wait. The full name, OpsDesk VPN, is in the menu, the tab and on the sign-in page.
- New menu in the website and the app: Home, VPN, Devices, Docker, Updates, Security, Files, Passwords, Activity. The list of machines is gone from the app's side; Devices shows
  problems first, and a machine's name is now a switcher to the others. Everything a right click did there works in Devices.
- VPN: all VPN devices with their QR codes, connected ones first, then exits, local network, DNS, domains, Online and the server.
- Docker: your stacks, each with one state and its uptime check on its own page, and a Restart for a whole stack. Containers and registries beside it. It warns when the checks have stopped.
- Security: what to fix first, each server's check-up, known weaknesses, blocked addresses and OpsDesk itself in one place. How you sign in stays in Settings.
- Clearer words and counts, two devices with the same name say what they are, and the phone's bottom bar no longer covers the last rows.

- **What the screens say now matches what happens:** about fifty fixes from comparing every screen with the code behind it.
  In the Windows app, links to your apps, routers and Proxmox open in your browser, and reports, logs and lists can be saved.
  QR codes and configurations are back on every device's VPN page. "Update due stacks" updates only automatic stacks with a
  newer image, and a failed or rolled-back update says so with the reason. Snoozed alerts wake up, a password vault whose
  storage can't be reached shows the error instead of offering a new vault, and a device's display name is used in the lists.
- **Fourteen fixes from a bug hunt:** a server that stops answering keeps its open alerts instead of reporting them as
  solved. A stopped upload to an S3 bucket no longer replaces the old file, and a move that was cut off can be finished.
  Copying a big file to a Windows PC can't fill the server's disk. Restarting, locking or browsing a Windows PC from here
  needs two-factor sign-in, like its updates did. OpsDesk itself is refused on the Online page under every one of its addresses.
- **Safer changes on your servers:** "Security updates only" installs exactly the updates you confirmed and nothing else.
  Turning on automatic security updates keeps your other update settings. A firewall, SSH or DNS change that fails is put
  back as it was, and two changes to one server no longer run into each other. A shared folder that really leads to a
  system folder is refused. An update never starts a stack you stopped.
- **Backups are complete:** they now hold the exit node keys and the Online page's list. A restore leaves public access off.
- **Apps, tidied up:** in the Windows app Apps, Stacks and Registries are three parts of one page, without a row of loose
  buttons or a window on top. A container is listed under its stack instead of beside it, and on its own only when it has a
  problem or you search for it. The page keeps itself up to date. Adding is under the + button, and the DNS test moved to
  Network, DNS; both on the website too. The chart of answer times is readable on a wide screen.
- **More fixes on the website and in the Windows app:** a Cloudflare or certificate token that does not work says so instead
  of "Saved". Domains still shows your own names when Cloudflare cannot be reached. In the app, DNS records and sites use
  the same full forms as the website. A failed check for updates no longer reads "Up to date", a refused keyfile is not used, and
  settings stay on screen after saving.
- **Windows app, VPN:** forgetting this PC never starts the old WireGuard connection the server already replaced. The leak check
  tests IPv6 outside the VPN and says when it could not check.
- **Installing and releasing:** an install that was cut off can simply be run again. A failed certificate renewal of a public
  site shows in the log. A Windows release never appears without its files, and a failed deploy says how to go back.
- **Fixes on the server:** removing a device or server switches its public sites off. A site without a certificate no
  longer stops the others. Alerts are not lost when sending is slow, Snooze and Acknowledge stay, and old alerts clear.
  An unused join command no longer removes a newer device with the same name. An update cut off by a restart says so,
  and a second update or stack change is refused while the first runs.
- **Fixes on the website and in the Windows app:** locking the passwords while they are being saved keeps them locked, and
  nothing typed is lost. A new text file never replaces an existing file. Adding a server goes on after a lost connection.
  Search results follow a delete or rename, and cut files stay when a paste is cancelled. A window that is working stays
  open, so a failure is always shown. In the app a running terminal survives a look at the VPN page or at another tab.
- **Windows app: Disconnect always gives the normal internet back.** The rules of DNS leak protection and the kill switch
  stayed in place after Disconnect until the PC or the VPN service was restarted. They are now lifted at once.
- **Windows app, more fixes:** cancelling the setup window or the file window no longer quits the app. The question about
  more networks through the VPN is asked once instead of every minute. After Forget, a VPN that is still on can be switched
  off on its page. The app connects to OpsDesk as soon as the VPN is up. "Check now" for Windows updates works
  without OpsDesk. The VPN page comes back after a crash, the window keeps its size, and a failed update is told once.
- **Windows app, second round:** an alert is notified once instead of twice and a click opens it in the app. An update
  that cannot install yet says what it is waiting for. Forget also signs the app out and clears its address. "Check now" for
  Windows updates shows that it is searching and always answers. The VPN page stays in place when you zoom, says it when
  OpsDesk is lost, and the app keeps trying to reconnect. The window has its own icon.
- **Windows app, each thing in one place:** This PC's VPN is one page with the connection, exit node and protection. Windows
  updates are only under Updates, the app's own version only at the bottom left, and this PC's options under Settings,
  This PC. When OpsDesk cannot be reached, the VPN page still has everything itself.
- **Windows app, fewer dead ends:** a switch only moves when the change is done, "Try again" never leaves you on an empty
  page, muted alerts stay muted, the page names this PC instead of the server, and links open in the app, not the browser.
- **Newer image:** Apps no longer says a stack has a newer image right after it was updated. OpsDesk asks the registry
  again as soon as another image is installed, instead of using an answer up to six hours old.
- **This PC's VPN page:** it no longer stays hidden behind Home. If it cannot open, the app says so and where the VPN is.
- **Restarting a server:** the app says "restarting" from the moment you press, follows the server, and shows when it is
  back, within seconds instead of up to five minutes. Until then it no longer says "needs a reboot", and a second press is
  refused instead of restarting the server twice.
- **One Windows app.** OpsDesk VPN and the full OpsDesk app are now one program with one icon and one installer.
  This PC's VPN is a page in it, and that page keeps working when OpsDesk cannot be reached. On the first start the
  old OpsDesk Preview is removed by itself, and your settings are kept.
- **Ten dark colour schemes, and a clear highlight on buttons:** choose Slate, Warm, Soft, Graphite, Forest, Ocean,
  Plum, Sand, Ink or Rose under Settings, Colours in the website and the Windows app. Warm is still the default, so
  nothing changes until you choose. The choice is saved for your account (and remembered in the browser, including
  the sign-in pages), and the terminal and charts follow it too. Action buttons, clickable rows and tiles now show
  a lighter surface and an accent edge on hover, the bright button a soft ring, and danger buttons a red edge;
  disabled buttons do not react. Softly, in 120 ms, and not at all when motion is reduced.
- **Files on your servers:** a Linux server under "PCs and servers" opens again, with the key OpsDesk manages it with.
  Before, it was looked for as a Windows PC. When a place does not open, the files of the place before it are no longer
  shown under its name.
- **Updates, last failure:** it only shows a failure that is still open. One that worked at the next try no longer stays
  red. Pressing it opens the failed run with its reason, instead of an empty list, and tiles that say 0 lead nowhere.
- **VPN app, updates:** when an update is in place but the old window stayed open, the window starts itself again. Before,
  it kept offering the new version and then said it was not newer.
- **Windows app builds:** a build no longer fails when the network is gone for a moment, as when OpsDesk itself restarts.
- **One version number for everything:** the server, the VPN app and the full Windows app now share one line of numbers,
  starting together at 3.2.0. An app is only published when something in it changed, so its number is the OpsDesk version
  it last changed in. Changes to pages the website and the Windows app share now reach the app by themselves.

- **VPN app, safer:** after a key change the old key is never used again once the new one is confirmed, so a short hiccup
  no longer leaves a PC offline. Settings only count once they are saved, and an address that does not answer makes way
  for the next one.
- **VPN app, clearer:** Windows updates that worked are no longer shown as failed, and sizes are right. When the kill
  switch blocks the internet, the window says so.
- **Windows app:** a half-saved update is cleared away, an update that does not install stops trying after three times
  a day, and downloads use far less memory.
- **Quieter:** pages stop asking the server for news while their window is hidden.
- **Website:** a link from outside, such as in an email, asks before it opens a terminal. Saving the vault needs the
  same confirmation as opening it, and an AI security plan no longer stays in the browser after signing out.
- **Files:** uploads over 8 MB to a Windows PC work. Files are never written through a link that leads out of the
  chosen folder, here and over SFTP.
- **Alerts:** email checks that it talks to the real mail server, the webhook's address is no longer sent to the
  browser, and used alert links stay used even when their record gets damaged.
- **Online page:** OpsDesk's own address can't be put online by mistake when its container has its own network.

- **Proxmox on the website works like in the Windows app:** servers and guests in a tree on the left, the chosen one on
  the right, storage and tasks as tabs. On a phone the tree is a list to choose from at the top. Both now use the same
  screen, so a fix reaches both at once.
- **A stack can take a secret from your vault.** Making or changing a stack now lists the settings it uses, with
  the missing ones marked. Type a value, or choose "Pick from vault": the vault is unlocked in your browser and only
  the value you pick is sent to the server. The stack's page shows which settings came from the vault and can update
  them all from it. You can change one setting without pasting the whole env file again. Stacks can now also be made
  and changed in the web interface (Apps, Stacks, "Make or change a stack").
- **When something fails, it says so, keeps going and is written down** (server, website and both Windows apps).
  - **Website and Windows app:** a part of a page that crashes shows "Try again" and the rest keeps working. Live
    numbers come back by themselves after a lost connection, and the page says when its numbers are old. No more
    "Failed to fetch" or "HTTP 500": plain words, with a reference to find it in the log on your server. Buttons do
    not stay busy for ever, and a change that worked is no longer shown as failed.
  - **Server:** the security check says "unknown" instead of "fine" when it could not read something. A damaged
    settings file is kept and named in the log. Background work that stops is logged and starts again.
  - **Full Windows app:** when OpsDesk does not answer, it says so and opens it as soon as it is back. Updates also
    work on slow connections, and after a failed one the app starts again on the old version.
  - **Windows VPN app:** a fault ends only the part it happened in. The kill switch and DNS protection stay on.
- **Passwords have their own page** (website and Windows app), no longer inside Files. The list uses the whole page and
  is sorted by name, with a copy button for the username and the password on every row. An entry opens to read first;
  Edit is a separate step. Folders show their full names, count what is inside them, and empty ones are folded away.
  Everything rare (generator, backups, export, master password) is in one menu. Old addresses still work.
- **Security: checked by four independent reviews, and every confirmed finding fixed.**
  - A saved password or key (AI, SFTP, ntfy, mail server) is only sent to the server it was typed for. Change the
    address and OpsDesk asks for it again.
  - Turning two-factor off, making new recovery codes, removing a passkey and telling PCs that the VPN server moves
    now need your password and a two-factor code.
  - Alert links work once instead of for 24 hours, and one-time codes in links no longer appear in the logs.
  - Deleting a vault or restoring an older copy asks for your passkey, when you have one.
  - SSH user names are checked, a container registry cannot send your login elsewhere, SFTP links cannot lead out of
    their folder, and a managed server that answers without end is stopped.
  - Many sign-ins at once no longer use up the memory, and strangers cannot keep you out of the public sign-in.
- **Faster:** the background jobs start about twice as fast, because the image now holds the compiled program.
  The list of security holes (megabytes) is only fetched again when it changed, and typing in a terminal or
  uploading a file no longer makes OpsDesk read everything again. More pages, apps and terminals can be open at once.
- Adding a server with a command works: one line to run on that server. The old commands could not work in Docker.
- **Full Windows app:** a warning about one server no longer shows on another machine that has the same name.
- **The same numbers and units everywhere:** speed is written one way, and Devices counts what needs attention the same way in its title and its filter.
- **One number for what needs you.** The top bar shows the same count as Home; a tab with a problem has a coloured dot instead of a number of its own.
- **Settings:** the name and the explanation of each part no longer run together.
- **The "finished" box goes away by itself** after a few seconds. What was copied stays in Activity, and a transfer that failed stays until you have read it.
- **The same names everywhere:** the first page is Home and the log is Activity, in the web interface and in the full Windows app. The Network pages have their tabs under the title, like every other page.
- **The Windows VPN app has the same colours and calm look** as the web interface and the full app: warm near-black and cream, dark only, plain rows instead of boxes. The setup window and the title bars match.
- **No more boxes, on any page.** The web interface and the full Windows app now look like the new Home everywhere: the most important fact in large type, then plain rows with a thin line between them.
- **Files is rebuilt.** It opens on a list of all your places (this server, PCs and servers, SFTP, S3 and the vault). The folder you are in is the title, and its path is clickable. Copy, cut, rename, download and delete appear when you select something, and the list uses the whole page.
- **Add an app and Find apps** open from their buttons instead of standing open on the Apps page.
- **Dark only.** The light version of the web interface is gone, also on the sign-in pages.
- **The web interface has Stream too**: Home opens with your live VPN traffic, on a PC and on a phone, and "Play the day" shows the last 24 hours again. Everything that was on Home is still there, below it.
- **One colour scheme in the web interface as well**: warm near-black and cream. The blue is gone, also from the sign-in pages.
- **The full Windows app shows one problem at a time**: click "things need you" on Home and the most serious problem fills the window, with its button and "Later". The arrow keys go through them, and "All problems" gives the plain list.
- **The full Windows app opens on Stream, its new Home**: your VPN traffic flows live to every device. A device with a problem changes colour, and its line breaks when it stops answering. Drag the timeline, or press "Play the day", to see the last 24 hours again. What needs you is listed beside it.
- **The full Windows app has one new colour scheme**: warm near-black and cream on every page, with green, amber and red only where they mean something. The blue is gone.
- **Adding a server from the full Windows app works again:** both by SSH and through a public address, the app sent a field OpsDesk does not take, so every try was refused.
- **Pausing alerts for one server works in the full Windows app.** It was refused every time, on the machine page and in Settings.
- **Containers can be updated from Apps while updates are paused:** the app now asks for a reason instead of stopping with an error. The form for server limits stays open when saving fails.
- **Proxmox has its own screen in the full Windows app:** servers and guests as one tree, with live load, hardware, snapshots, backups, storage and tasks beside it. Deleting, rolling back and restoring over a guest ask for its name first.
- **"SSH keys only" no longer says it failed when it worked.** OpsDesk took the finished undo timer for an error.
- **Automatic security updates:** the button that switches them on now says so, instead of "Let them in".
- **A tidier Updates page in the full Windows app:** each part has its own panel, the main buttons come first and the rest are under "More".
- **When you connect OpsDesk's own server as a managed server,** a page that was open for it follows along.
- **Ask OpsDesk and the home map have their own screens in the full Windows app.** Ask keeps your earlier questions and the audit beside the conversation. The map shows your home network and the VPN in 3D, with every device in one table under it.
- **Less memory kept:** a removed device's page is forgotten, and a long upload no longer leaves something behind for every piece it sent.
- **Docker stacks have a screen in the full Windows app** (Apps, Stacks): make one from a compose file, see what it wants and every risk before it starts, and change, stop or remove it.
- **The web interface can be switched off** (full Windows app, Settings, Web interface) if you only use the app. It stays on unless you change it, and switching it off asks for your password. Sign-in, the app, invites and alert links keep working; a phone then cannot manage OpsDesk. To get it back without the app, run `docker exec opsdesk opsdesk-vpn-passwd --web-on` on the server.
- **The VPN app's messages stay in the Windows notification centre** until you have read them, and a click opens the page they are about.
- **The full Windows app has its own sign-in screen:** password, two-factor or recovery code, passkey, and the first setup. When a session ends, signing in brings you back to where you were. The rules, limits and lockouts are the ones of the web page.
- **All devices in one table in the full Windows app** (click "Machines"): sort, filter, choose several and change them together. An alert opens on a page of its own.
- **Smoother, and lighter when left open:** a live update now redraws only the parts that show it, in the app and on the website; nothing ticks in a hidden window, and the Windows app stops drawing when it is closed to the tray.
- **The full Windows app has its own sign-in and first setup:** password, two-factor or recovery code, passkey, and creating the admin account from the setup link. When a session ends, you sign in and are back where you were.
- **The full Windows app has its own screens for Apps, Updates, Network, History, Settings and Add a device,** with everything the website's pages do, made for a wide window: a list on the left, details on the right, usable with the keyboard.
- **In the full Windows app, a machine's health, security, VPN access, shares and settings open under its own tabs,** without leaving the machine. Security has its own screen (sign-in, passkeys, connected apps, the check-up and blocked addresses), and DNS, Domains and Online now sit in one row with the rest of Network.
- **The full Windows app has the website's 3D look:** raised panels and keys, and your servers as towers with their disks as tanks on Home.
- **In the full Windows app,** right-click a machine for its files, terminal, updates and restart; Ctrl 1 to 7 open the pages, F1 lists the shortcuts, and a line at the bottom shows the VPN, your sign-in and running jobs.
- **New: make a Docker stack on a managed server from a compose file.** OpsDesk first reads the file on the server and lists its risks in plain words; it starts only when exactly those are accepted, never over something that exists, and a change that fails is put back. Needs two-factor sign-in. For now only through the API; the screen follows in the Windows app.
- **The release page keeps the last three versions of each Windows app.** Older ones are removed when a new one is published.
- **Every page is in the full Windows app now.** Apps, Updates, Files with the vault, Network, History, Settings, adding a
  device and each machine's own settings open in the app's window, in its colours; nothing opens the browser any more.
  The + button at the top right adds what belongs to the page.
- **The full Windows app shows its version and updates at the foot of the sidebar.** One button checks for a new
  version; when there is one, the button there installs it.
- **The full Windows app updates itself.** It looks for a new version every six hours, checks its signature, and installs
  it once its window has been hidden and idle for five minutes: never during a terminal session or a file copy. "Check
  for updates" and "Update and restart" are in the menu of its icon by the clock. Install this version once by hand.
- **The full Windows app now shows the server OpsDesk runs on as the server it is.** It no longer names the
  container's system or lists the container's files as the server's, and offers to connect the server instead. A
  connected or managed server's files open with the key OpsDesk manages it with, so no separate SFTP sign-in is needed.
  This needs two-factor sign-in, as a terminal does. An update of the Windows app is never offered as an OpsDesk version.
- **The Servers page of the Windows VPN app is readable again.** Recent alerts are plain rows instead of grey buttons, an
  alert that came several times is one row with a count, the list of servers uses the whole page, and no device says
  "Online" twice.
- **The Windows apps are built with the newest tools**: Python 3.15.3, and WiX 7 for the installers. The VPN
  app's installer now also finds the choices you made before, such as no desktop shortcut.
- **A full Windows app is on its way**, beside the web interface and separate from the VPN app. Home, a page for each
  machine with its files and terminal, search with Ctrl K, and alerts in the Windows action centre. It is a preview:
  every new version is on the release page, and it needs no administrator to install.
- **An exit node nobody uses is no longer called "not answering".** OpsDesk waited for a sign of life that an idle
  exit node may rightly hold back for two minutes. It now asks for one every half minute. Devices set to go out through
  this server while their exit is down are no longer moved for nothing either.
- **The VPN page is readable again.** Server, Exit nodes and Local network were squeezed next to each other on one page,
  with text cut off. Each has its own tab now, over the whole width.
- **The Windows app has its own icon**: the website's shield with a keyhole, on the taskbar, in the window and in the
  installer. Next to the clock it is always the same shield, with a yellow triangle or a red cross when something is
  wrong, and grey while there is no connection. It is sharp in every size and on light and dark taskbars.
- **A failed update of the Windows app no longer costs the VPN's protection.** When Windows took an update back, the VPN
  service lost the account its protection rules need: "Windows refused the rules". It now repairs that and starts again
  by itself. The app says why Windows refused.
- **Updates of the Windows app fail less often.** The step that stopped one no longer needs a console window and can no
  longer undo the update, a failed update is tried once more, and the Updates page says what went wrong.
- **The app and Windows are no longer updated at the same time.** One waits for the other.
- **The Windows app is now built on a Windows PC**, with the usual Windows installer tool (WiX). Every version is tried as
  a new installation and as an update over the published one before it goes out. The PC must be on for a new version.
- **The Windows app keeps its WireGuard up to date by itself.** Every Monday OpsDesk's build looks for a newer WireGuard,
  puts it in the app, runs every check and a trial installation, and publishes the new version, which PCs then install.
  If anything fails, nothing is published and an issue on Gitea says so.
- **Sign in with a passkey.** Add one under Settings, Security, then sign in with a fingerprint, face or PIN instead of
  typing the password and two-factor code. The password (and code) still work. Passkeys need an https address with a name
  for this server, and only work when you open it at that address. Removing one signs out every other browser.
  Set `OPSDESK_VPN_CANONICAL_URL` to choose that address; the compose files now pass it on.
- **With a passkey added, OpsDesk asks "is it you?" again** before downloading a backup or opening a vault, if you have
  not confirmed in the last 10 minutes. Confirm with the passkey or the password.
- **Lost the device with your passkey?** `opsdesk-vpn-passwd --remove-passkeys` forgets all passkeys and signs everyone out.
- **The two-factor and sign-out windows show what went wrong,** such as a wrong password. The message was hidden behind them.
- **The Windows app really updates itself now.** OpsDesk never learned about new versions of the app, so PCs said "does not
  know the newest version yet". The server now looks every hour. In the app, Updates has a "Check for updates" button that
  looks right away and shows the answer in the window, with a button to install what it found.
- **Windows app: "Remove WireGuard" goes away once WireGuard is removed.**
- **Every change to the Windows app is published right away.** A new version is built, signed and offered to PCs as soon as
  the change is released, without a separate step.
- **Updates: "Policy, restarts and choices" uses the whole width.** Its cards stand side by side instead of in one narrow
  strip, so restarting, the policy and "Remove from management" are in reach without zooming out.
- **Windows app 1.3.1: "Check for leaks" no longer reports a leak that is not there.** Windows tells a program that a DNS
  question was sent even when the firewall drops it. The check now counts only an answer from another DNS server.
  Text in the window can no longer be selected by accident.
- **Removing a device removes it everywhere.** A managed server you remove from the VPN also leaves Updates, Devices and
  monitoring, instead of staying in the lists as unreachable. Its history is kept.
- **Releases are built on the server that runs OpsDesk**, so a new version no longer depends on a separate build machine.
- **Windows app 1.3.0: a real installer.** One `.msi` with a short setup wizard installs the app and its VPN service,
  replaces an older version by itself and is removed cleanly from Windows' list of apps. It asks for permission once;
  later versions are checked against our signature and install by themselves.
- **Windows app: a window of its own.** Double-click the icon for the VPN, exit node, protection, servers, Windows
  updates and settings. The right-click menu is now only a short list.

- **Fewer pages.** The menu is now Overview, Devices, Apps, Updates, Network, Files, Activity and Settings. Docker and
  More are gone: Apps holds the apps with their uptime checks (one card each), Containers, Stacks and Registries;
  Devices has List, Map and Proxmox; Updates has Overview, Security, Schedule (with the rules) and History, and a server
  is its opened row instead of a page of its own; Vault is under Files; Network has Overview, VPN (with exit nodes and
  local network), DNS and Domains (with Online). Old links, also those in messages already sent, lead to the new places.
- **Removed: the app store** (with "Describe an app", AI proposals, install, move and repair) **and the Reports page**
  (patching compliance report and usage export, as CSV). The morning summary is no longer repeated on Activity; the
  daily news on the Overview and the phone and email message stay.
- **Menus:** long descriptions no longer run into the page name, and one service check reads "1 check".

- **Add the server OpsDesk runs on.** Add device has a new choice, "This server": paste one command there, compare the
  fingerprint, and its updates, CVEs and history appear like any other server's, in one row. OpsDesk gets root over SSH,
  only from the server's own VPN address. An update that restarts Docker (and so OpsDesk) finishes on the server, and
  the history gets the true result afterwards. Nothing automatic reboots it or updates Docker there, and self-healing
  never restarts Docker, SSH or WireGuard on it.
- **Clearer update details.** Opening a server or Windows PC on Updates now starts with one plain status line and a compact set of cards for waiting updates, CVEs, system details, automatic updates, recent installs, containers, old code and safe copies. The CVE list can open directly on one server and its fix state.
- **Windows app 1.2.2: a real window.** Opening the app or left-clicking its icon shows a window with VPN, Protection, Servers, Updates and Settings, in light or dark like Windows. The tray menu is now just the status, Open, Connect or Disconnect and Quit. Closing the window leaves the VPN running. It needs Microsoft Edge WebView2, which Windows 11 has; without it the full menu comes back and says why. The page is part of the program and cannot reach anything else.
- **Windows PCs: read and install Windows updates.** The app asks Windows' own update agent as the signed-in user in a separate low-priority worker child (at most five minutes) 10 minutes after start, every 12 hours and when asked from OpsDesk; it skips battery below 30 % and metered connections unless asked, and sends the record only while managing is on. OpsDesk can check now and install security, all or chosen updates after a confirm window that lists exactly what will be installed; driver and feature updates start unticked and are named. Only the VPN service has administrator rights, through one extra pipe message carrying update ids only: it searches again in a worker child of its own program file (never inside the VPN service, so a COM fault cannot drop the tunnel), takes only waiting ids, installs each chosen update on its own through Windows' own update agent, reports progress (searching, downloading n of m, installing n of m, done, failed with Windows' own code in plain words), counts "succeeded with errors" as done with a warning, and never restarts the PC. One failed update does not stop the rest: the history shows for example "2 of 3 installed; KB... failed: ...". One run at a time, it keeps going if the app closes, and the result reaches OpsDesk when the VPN comes back. Runs appear in History like a server's; the PC notifies when an install starts and ends, asks **Restart to finish** with **Later**, and an OpsDesk restart gets a 2-minute warning with Cancel restart. Without the VPN service OpsDesk says updates are installed in Windows' own settings. Off by default: no automatic Windows installs.
- **Refresh the daily news by hand.** The Overview's daily-news slide now has a round refresh button that writes a fresh
  summary from the last 24 hours without sending a phone or email message or changing the next morning summary. It shows
  writing and failure plainly, keeps the old news while it works, and falls back to a plain summary when AI cannot be used.
- **"Running for" on the Overview** shows how long the VPN has run again: its start time was lost when the container was replaced.
- **Outstanding CVEs** counts servers and PCs that are not checked apart from those only partly checked, and names each one once.
- **Outstanding CVEs no longer show a server as clean when the stored lists were fetched before its
  packages were known.** Each list remembers what it was filtered for, so a later package, release, Windows
  build or new server makes it download the list again in the background (at most once an hour, low
  priority). Until then the server says CVEs are not checked yet, or that a few packages are not checked
  yet, instead of "No open CVEs". The server OpsDesk runs on is named in the coverage note with "To check
  it, add it as a server", and a Windows PC whose app does not send its full build says to update the
  OpsDesk app.
- **Updates is one full page.** The Waiting tab now opens to a dense overview of every server and Windows PC: security, other and container updates with their oldest wait, restarts and their reason, last install, next automatic install, safe copy status, full package and container tables, the next seven days, recent runs and the last 90 days. Each row keeps the existing install, restart and check buttons, and adds waiting packages, what each touches, old-code services and containers. Needs attention lists failed runs, stale or failed checks, overdue security and restarts, unsupported systems and low disk space with a button to the fix. Windows PCs show KB updates and "Restart to finish" from their stored record, and never-sent or switched-off PCs say so without guessing. The demo has six servers, two Windows PCs and 90 days of history.
- **Outstanding CVEs** on the Updates page and each server's Security page: the free Debian, Ubuntu, CISA
  known-exploited, EPSS and Windows MSRC lists are fetched once a day, one at a time and matched locally to each
  server's installed packages. Shows an update waiting, no fix yet, or fixed after a restart; unimportant CVEs
  are counted apart, Docker images are not covered, and a list that cannot be read keeps its last good copy with
  its age shown. No server name or package list is sent anywhere. Ubuntu uses the CVE OVAL file, so needed,
  deferred and ignored CVEs appear as no fix yet, with the USN list as fallback when only CVEs with a fix are
  known. One CVE is one row across Debian and Ubuntu servers with versions per server; the overview fact and
  server counts lead with the CVEs an update or restart fixes, the table opens on "You can fix", no-fix CVEs are
  a counted filter, and attacked no-fix CVEs always show. OpsDesk asks for the installed list by digest, so a
  restored database or new install gets the full list on the next collection, and the 90-day chart now sits
  under Coming up on desktops. The CVE section has no Refresh view button: the page refreshes itself.
- **DNS leaves where the device's internet leaves.** A device that uses an exit node now has its names looked up through that exit too, with
  the same internal names and ad blocking. While the exit is down its lookups fail; they never go out through your own connection. Every VPN
  device gets OpsDesk's DNS, also when an app asks a public DNS server such as 8.8.8.8; DNS servers in your LAN and on the VPN stay
  reachable. Network, Exit nodes says for each device whether its DNS leaves there too, or why not. Encrypted DNS inside an app or browser is not
  changed. Changing the exit node also ends the device's old connections at once, so pages do not hang.
- **Windows app 1.2.0 is the VPN.** One-time setup runs in the background and can be cancelled safely. PCs make their own key and keep the old tunnel as a fallback.
- **Windows app 1.2.1**: setting up the VPN is one window that shows each step, waits by itself while the PC is offline, and checks that the old connection is back when something fails. `--update` updates an installed app from its OpsDesk terminal, without clicks. **DNS leak protection** (on) keeps every lookup at your server and IPv6 out of the way, and the **kill switch** (off) blocks the internet when the VPN drops. **Check for leaks** tries both. Update the VPN part once from the menu.
- Exit nodes: the Windows app says when your internet leaves through the new exit and always shows the current one. Open pages reconnect at once.
- Moving the VPN server: under Network, VPN, PCs with the app learn a new address beforehand and keep the old one as a fallback.
- Docker Hub keeps only the newest image: a release deletes the one it replaces, also by its hash.
- OpsDesk VPN has a licence: anyone may use it free of charge; nobody may rename it, present it as their own, or sell it.
- OpsDesk now looks for a new version on Docker Hub, where the image comes from, and the image no longer names any of its maker's own servers
  or addresses. A check in every build keeps it that way.
- New versions of OpsDesk no longer get a release page on Gitea: the image goes to Docker Hub, and OpsDesk reads the version tag to tell you
  about a newer one. The release page is only for the Windows app. The old image is removed from the server after a healthy automatic update.
- **Manage a Windows PC** through the OpsDesk tray app, without SSH: its health with history, a terminal, its files, restart, shut down
  and lock, all from its own page. Make a token with "Manage a Windows PC" for that device, then switch managing on in the app's
  menu. It works while someone is signed in to Windows. The app can also choose the PC's exit node. Opened from a download, it can install itself for the current user, update an installed copy in place while keeping settings, token and choices, or remove itself with `--uninstall`.
- Security: **Fix with AI** on a server's "To fix" list makes a plan from OpsDesk's own fixes. You tick the steps and confirm once; each step shows its result, with a button to undo it. Nothing runs before you confirm.
- Security: a hosting provider's tools that can run commands on your server, such as the QEMU guest agent, can be removed and kept from coming back, and installed again later. Automatic security updates can be switched on from the same list.
- Connected apps: a token can now also choose the exit node of the one device it is made for, and only from that device.
- Device pages: the traffic chart keeps small, readable labels on wide screens and phones.
- Settings, Security: a rebuilt two-column page for signing in, signed-in browsers, connected apps and container hardening, with each change in its own window.
- Device pages: a phone or PC now shows its data used as a chart, its recent activity and its exit node, in place of an empty page.
- **Windows tray app**: a small icon next to the clock shows how OpsDesk is doing, lists open alerts and devices, and notifies you
  of new alerts. One `.exe`, no installer, on the release page as `desktop-v1.0.0`. It only looks: connect it with a token from
  Settings, Security, Connected apps. Windows will say the publisher is unknown, because the file is not signed.
- Settings, Security: **Connected apps**. Press + to make a token for an app that only looks, such as the Windows tray
  icon: health, open alerts, which devices are online and exit nodes. It cannot change anything or read keys, passwords,
  settings or logs. It is shown once, ends after 30 days, 90 days or a year, and stops within seconds when you revoke it.
- Settings, Security: change your password there. It signs out every browser and, unless you say otherwise, connected apps.
- The button for choosing a file looks like every other button, in the vault and during setup.
- Vault: **History** on every entry: see older versions, copy an old password, download an old attachment, or put a version
  back. **Password** at the top changes the master password or keyfile, then reads the saved file back to prove it opens.
- Vault: restore entries and folders from the Recycle Bin, or empty it. Rename, move, nest and delete folders.
- Vault: a vault without a Recycle Bin (some imported ones) gets one on the first delete, so nothing is deleted for good unasked.
- Overview: four slides to swipe through in place of "Your servers": your servers, your network right now, your daily news
  and world news. Use the dots, the arrows or your finger; it never moves by itself.
- Overview, **Your network**: steady figures (the average of 30 seconds) in place of ones that jump, and more of them: data
  each hour, what used the most in 24 hours, DNS lookups and how many were blocked, and how long the VPN has been up.
- Menus: the arrow keys, Home and End move through a right-click menu, and Escape closes only the menu on top and returns
  you to where you were.
- Overview, **Your daily news**: a few lines the AI writes with the morning summary, and figures OpsDesk counts itself: data
  used, addresses your devices connected from and their countries, addresses banned and where they are based, packages updated.
- Daily news and morning summary: "255% more than usual" is no longer told as "255% of usual".
- Daily news and morning summary: "disk full in 2 days" is worked out from the last week, and only after three days of
  history. A new server that had just installed its updates was reported as filling up.
- Overview, **World news**: BBC headlines. OpsDesk reads them for you, so your browser contacts nobody until you open one.
- Online (new, under Network): put an app on the internet, wherever it runs. Press +, choose the server and the app on it, or
  type any address on your network or VPN, then a name, a domain and who can open it. OpsDesk tests the way there, gets the
  certificate, makes the DNS record and forwards `https://name.domain:45000`. Nothing is installed on the other server.
- Online: a site asks for your OpsDesk sign-in and two-factor code first, unless you choose Everyone. OpsDesk itself is never
  online, and nothing is open until you turn on Public access. One switch closes everything.
- Apps: **Set up with AI**. Paste a GitHub, GitLab or Codeberg link or a Compose file and say on which server, such as
  "https://github.com/… on storage". OpsDesk reads the repository, the AI prepares the app, the safety checks run, and
  you press Install. An app that has no ready-made image is said to have none.
- Apps: an app's page shows its public address, or **Put online**. The address follows an app you move to another server, and
  goes offline when you remove the app.
- Ask OpsDesk: ask for a change in your own words, such as "send Samsung through uk" or "add the name plex for storage". It
  shows a button and exactly what will happen; nothing changes until you confirm. It covers exit nodes, internal names, ad
  blocking, devices on or off, home network access, containers, uptime checks and holding off updates.
- Security: **Explain this** on every check that is not fine, **Is this normal?** on new ways into a server and **Who is this?**
  on blocked or looked-up addresses. They say what it means on that server and what to press; nothing is accepted or changed.
- Security: OpsDesk now watches every way into your servers: SSH keys, accounts, start-up services, scheduled jobs, software
  sources, open ports, kernel modules, changed programs and the tools a hosting provider uses. The first check is taken as
  normal. Anything new after that gives one warning per server, until you say "This is mine". Every change is in Activity.
- Vault: saving no longer fails with "error loading dynamically imported module" when OpsDesk was updated while the vault was
  open. Everything the vault needs is loaded when it opens.
- Vault: importing from Bitwarden now brings payment cards, identities, SSH keys and every web address of an item, and two
  fields with the same name no longer overwrite each other. Only passkeys can't be moved; the import says so.
- Updates: **What could break?** reads the release notes of the waiting packages and images, looks at what runs on that server,
  and says whether to install, take care or wait. Nothing is installed by asking.
- **Morning summary:** once a day (default 08:00, changeable) a short phone message says what happened since the last one, what needs you and what is fine; tap it to read the full summary and ask follow-ups at `/app/ask/x-morning-<date>`. The latest is a panel at the top of Activity, it falls back to plain text when AI is off or fails, and the old nightly switch turns it on. The nightly audit now only runs on request.
- AI assistant: an **Explain** button on alerts, the first problem on the Overview, update logs, container logs, services and
  error messages. It says what happened, the likely cause and what to do, and changes nothing until you tap a fix.
- Alerts on your phone get their likely cause a moment later, in the same notification and without a second sound. It can be
  switched off under Settings → AI assistant.
- App store: "Describe an app" turns a description or a pasted Compose file into a proposal you can read and edit, then
  installs it on a server like any app of the store. It works without AI when you paste the Compose file yourself.
- App store: OpsDesk checks every Compose file strictly (no privileged mode, host paths, devices or host network) and makes
  the passwords itself; the model never sees them.
- App store: "Repair with AI" on an app of your own that fails or stops shows what it would change, line by line, and
  changes nothing until you press Apply.
- AI assistant: works with a key from Anthropic, OpenAI, Google Gemini, OpenRouter, Mistral, Groq, DeepSeek, xAI or
  OpenCode, with any other OpenAI-compatible address, or with Ollama on your own machine. The settings page shows where AI
  is used, what each part sends and how many tokens it took this month, with a switch per part and a monthly limit.
- AI assistant: changing the provider no longer keeps the old provider's key.
- Updates is now its own place in the top bar, for every server at once: **Waiting** (what to install, what to expect, and
  Install, Restart or Update containers per server), **Schedule** (the next 14 days and pauses), **History** and **Rules**
  (which servers follow which rule). Each server's own page is at `/app/updates/server/<id>`; the old
  `/app/devices/<id>/updates` links still work and the device page no longer has an Updates tab. Vault and Proxmox moved
  under a "More" tab. New read operation `patching.policies_fleet`.
- "Freeze" is now called "pause" everywhere you see it ("Updates are paused", "Why update anyway?").
- Vault: a new vault in an S3 bucket that does not exist yet creates the bucket, instead of failing with `NoSuchBucket`.
- Security: three warnings now have a **Fix it** button. "No firewall" turns on a firewall that lets in only what answers
  today, keeps the VPN, Docker and exit nodes working, installs fail2ban, and undoes itself if OpsDesk can no longer
  connect. "Nothing is blocking repeated password guesses" installs fail2ban. "Security updates waiting" installs them.
- Installing something on a server (iptables, fail2ban, NFS tools, joining) waits up to five minutes when that server is
  already installing updates, instead of failing on the package lock.
- A server that is not a guest on your own Proxmox no longer shows the "Pre-patch snapshots" panel.
- Adding a rented server (VPS) is simpler: choose "Somewhere else" and paste one command on it. Nothing has to be opened to
  the internet for it, and a server without `curl` gets it installed.
- Setting up an exit node installs `iptables` and `sysctl` on that server when they are missing, as on a
  fresh Debian 13.
- **Vault (KeePass):** a new `/app/vault` tab that opens and edits `.kdbx` files (KDBX 4 with Argon2id, 64 MiB,
  3 iterations) strictly in the browser — your master password and entries never leave your device. Store encrypted
  vaults on this server (last 10 saves plus 14 daily copies) or in an S3 bucket, with safe create/update checks,
  conflict merging, one-time codes (`otp`, `TOTP`, `TimeOtp-Secret-Base32`), tags, expiry, custom fields,
  attachments, Recycle Bin, password generator, backups/restore, and encrypted or unencrypted JSON export/import
  (including Bitwarden JSON with warnings for skipped fields).

- Vault: after merging with a change from another device, the entry you have open shows its newest version. Saving never
  replaces a newer password without asking first.
- The top bar fits smaller laptop screens again, and updating OpsDesk no longer waits 30 seconds for open browser tabs.
- The interface opens faster: the first page loads a quarter of the code it did, and the rest follows on its own.
- Slow uploads no longer lose their connection halfway through a piece, and trying a stopped transfer again no longer
  cuts off the new run.
- One bad live update, a mistyped address or a browser that blocks storage no longer breaks a page.
- Updating OpsDesk lets a running background job, such as a certificate renewal, finish first.
- A restore link never goes from https down to http, and an http link needs the backup's SHA-256.
- **Security check-up:** what to fix first on every server and on OpsDesk itself, under Settings, on each server's own
  Security tab and in Ctrl+K. Safe fixes show what they change first, with Undo right after. Where CrowdSec is installed you
  see what it blocks and why, and can look up, block and unblock an address.
- **Domains, redesigned:** every domain your Cloudflare keys can reach is in one list with its internal names and
  certificate. Open one to search, add, edit or delete its public DNS records, one or many at a time. Edits show the
  old and new value first, and every change can be undone. Cloudflare keys have a window of their own.
- No package stays held back from updates on a managed server: OpsDesk releases any hold it finds within half an hour
  and says so in Activity. Packages your update plan leaves out are still left out.
- Every managed Linux server gets the latest stable Python by itself, as `python3.15` next to the system's own
  `python3`, which stays as it is. New servers get it too, and new releases follow within a day. A server's Updates
  page shows both versions, and Activity shows each install.
- OpsDesk's own parts are up to date: the newest Python build, libraries and icons.
- A server's Updates page no longer jumps around when you install updates: the updates and their confirm box come
  first on the left, everything else stays where it is.
- Files: uploads go in pieces of 8 MB, each stored where the file goes before the next one counts, so the bar
  shows what is really saved and there is no long "Saving…" at the end. A piece that fails is sent again by
  itself, and after a dropped connection (even of a few minutes) or an OpsDesk restart the upload carries on
  where it stopped. Many small files go up to three at a time. Downloads of single files can be resumed by the
  browser, and copying one file between stores has no 4 GB limit any more.
- Files: an upload now really carries on after the connection drops, also while a file is being started or
  finished. It says when the connection is lost and goes on as soon as it is back. A problem at the very end no
  longer throws away what was already uploaded.
- **Proxmox has its own tab**, with every guest, the storage and the tasks of your Proxmox servers. Create a container
  or virtual machine, copy, restore, back up, snapshot, change its cores, memory, disks and network, or delete it.
  Containers get a Console button. Deleting, rolling back and restoring over a guest ask you to type its name, and the
  guest that runs OpsDesk is protected. This replaces the Proxmox part of a server's Updates page.
- Internal: merged duplicate CSS selectors across `style.css`, `theme.css`, `ui.css` and `board.css` into one rule each (computed styles unchanged; `depth.css` and `keys.css` remain last).
- Internal: removed an unused frontend component and unused CSS classes outside the Files explorer.
- Internal: removed two unused names from the root helper (`parse_kv_args`, `HELPER_BIN`).
- Internal: removed unused Python helpers, dead history and store queries, and old mounts helpers that the helper's own implementation replaced.
- Internal: the docs describe the current app: `PATCHING.md` and `PROXMOX.md` rewritten, `ARCHITECTURE.md` updated, finished briefs and old audit/speed notes removed, and the remaining target/roadmap kept in `ROADMAP.md` and `ARCHITECTURE-TARGET.md`.
- Internal: comments and the app entry point now refer to `docker/jobs.sh` and the unprivileged web process, not the old systemd timers or root web process.
- Files: copies and moves now run on the server. Closing the tab changes nothing, and after OpsDesk restarts (every
  update does) an unfinished copy carries on from where it stopped. If a file with the same name is already there,
  you are asked once, before anything is copied. A dropped connection is tried again a few times; then the copy
  stops with the reason and a "Try again" button that continues with what is left. Stop works within a second or
  two and removes the half-copied file. A move deletes an original only after its copy has been checked. The tray
  shows each copy with its progress in bytes, on every device. Copies between stores no longer stop at 4 GiB.
- Files: copying and uploading to an SFTP server is much faster on a distant server: OpsDesk no longer waits for
  an answer after every 32 KiB (a server 20 ms away went from under 1 MB/s to over 25 MB/s). A copy inside one
  SFTP server is done by that server itself when it allows it, so nothing travels through OpsDesk. A file is
  only given its name once its size has been checked.
- Files: uploads and copies to S3 no longer pass through the container's small /tmp, so files over 64 MB work on
  a fresh install. OpsDesk checks there is room first and says so when there isn't.
- Files: the folder list on the left keeps names readable deep inside a server. Each level is indented much less,
  and not at all past the fifth. Drag its right edge (or focus it and use the arrow keys) to make the list wider;
  your browser remembers the width, and a double-click resets it. Hover over a cut-off name to read all of it. The
  open folder is scrolled into view in the list, an empty folder loses its arrow, and the list no longer scrolls
  sideways.
- **OpsDesk is 3D now.** The Overview opens with your servers as towers on a floor: taller is busier, the strip shows
  memory, the light shows its state, and the lines are your VPN. Tap one for its meters, its page or a terminal. Disk
  space is shown as glasses that fill up. The home map starts with the same picture of everything you have.
- Every page has the same depth: raised panels and tiles, sunken fields and meters, lit status lights, and a floating
  bar at the top (and at the bottom on phones). Sign-in too. The table of servers on the Overview is in Admin mode.
- The home map offers "Wake" only for things that can be woken, not for bulbs, speakers or phones.
- Files: once you have an S3 store or SFTP server, its page shows only what is connected. Adding one is done with the
  + buttons (at the top, or next to SFTP and S3 on the left), which open the form in a window from any Files page. The
  form asks only for what is needed; the rest is under "More options". The same goes for Docker registries.
- Network: buttons that only opened another tab ("Change DNS and blocking", "Edit defaults" and others) are gone. The
  title of each panel opens its page.
- **Home map**: Network > Home map shows everything on your home network and the VPN in one picture: your router,
  servers, virtual machines, phones, TVs and plugs, with who made them and whether they are on. OpsDesk looks
  every two minutes, from a server that is on that network.
- **You hear about unknown devices**: what is there in the first day counts as yours. After that, a new device
  sends an alert with an "It's mine" button, and shows on the Overview. A houseful of guests is one alert.
- **Wake a sleeping computer** with a tap on the map, or from the alert that a server cannot be reached. OpsDesk
  waits and says whether it answered. Wake-on-LAN must be on in its BIOS.
- Another network behind a managed server is only looked at after you turn it on, and rented servers never look.
- **Raised buttons.** Every button in the app now has a lit top, a visible edge and a shadow, and goes in when you
  press it. The main action on a page is blue, and buttons you can't use yet lie flat. Dark and light.
- Fixed: after you connected an SFTP server or S3 store, the list on the left still said "No servers yet" until you
  reloaded the page.
- **Ask OpsDesk.** Type or say "Why is storage slow?" or "What changed last night?". It looks at your servers,
  containers, their logs, your services and what happened, and answers in a few sentences, with what it looked at
  underneath. It can't change anything: when a restart may help, that is a button under the answer, and it asks first.
  Ask from the Overview, from the search box (Ctrl+K) or from an alert with "Ask why". It uses the AI connection you
  already set up. Passwords, keys, email addresses and visitors' addresses are removed from log lines before they are
  sent.
- **The AI audit is easy to find again.** What last night's audit found is on the Overview and beside Ask OpsDesk, with
  the fix for each point and "Ask about this". It is no longer hidden under Activity, Reports. If the last one failed,
  the one before it is shown.
- **Fix it from the notification.** An alert on your phone now has buttons. The first one is what may help, such as
  "Restart plex" or "Clear old images", and asks you to confirm. "Snooze 1 hour" and "Acknowledge" work from the
  notification itself, without opening anything; if OpsDesk can't be reached, it says so and the buttons stay. Email,
  ntfy and webhook alerts get the same buttons.
- **Every alert has its own page.** Tapping a notification opens it: what is wrong and since when, the button that
  may fix it, the last lines of the container's log, and snooze for an hour, 8 hours, a day or until it clears.
  iPhones show no buttons on notifications, so this is the way there. What is wrong now is also listed at the top of
  Settings, Alerts.
- **Fixed: "Resolved" now replaces the alert it belongs to** on your phone, for servers too, and two servers with the
  same problem no longer replace each other's notification.
- **The Backup page is gone**, with its "No backup downloaded yet" reminder, the restore drill and its off-site
  copies. Off-site copies only ever held a copy made just before a restore, so they protected very little. Copies
  that are already on your S3 storage stay there. Everything OpsDesk knows is in `/etc/wireguard`,
  `/etc/opsdesk-vpn` and the volume `opsdesk-state`: include those in your server's own backup. The setup page of a
  new server still restores a backup file. The Overview now shows how many of your services answer instead.
- **Self-healing rules.** "If Plex does not answer for 2 minutes, restart it", "if this disk passes 90%, clear old
  Docker images". OpsDesk tries the fix, checks that it worked, and only sends an alert when it did not; the alert
  says what was tried. Turn one on with a tap under Settings, Self-healing, or on the page of an app or a check, and
  use "Try it now" to see it work. It never restarts something you stopped yourself, gives up after three tries in
  six hours, and everything it does is in Activity.
- **App store.** Install Immich, Jellyfin, Vaultwarden, Home Assistant, Paperless and eleven other apps on any of your
  servers from the Apps page. Choose the server and, where it matters, the folder; OpsDesk checks memory, disk space
  and ports first, downloads and starts the app, gives it an internal name, puts it on the Apps page, checks it every
  minute and includes it in the stack updates. Closing the page does not stop an install, and one that fails says
  why and can be tried again. A server without Docker (Debian or Ubuntu) can get it with one button.
- **Apps are private by default.** They listen on the server's VPN address only, also on a server with a public
  address. Opening one from the home network without the VPN is a choice per app. Apps that need HTTPS (Vaultwarden,
  Actual Budget) get a certificate for their own name, renewed by itself. Passwords are made on the server that runs
  the app and are not kept in OpsDesk.
- **Move an app to another server with its data.** It stops, is copied, and starts there. If that fails, the old one
  starts again, and after a move the old copy stays until you delete it. Removing an app keeps its data unless you
  ask to delete it.

- **Fixed: "Find apps on your servers" found almost nothing.** The servers were still asked with an older script that
  did not name the ports. Plex now opens at its own page, a page that asks for a sign-in counts as working, and a
  proxy's port is no longer mistaken for an app.
- **Apps.** One page, also in the phone's bottom bar, with everything you open in a browser: a tile per app with its
  icon, whether it answers, and its last 24 hours. Put them in groups, search them, and tap to open one in a new tab.
  "Find apps on your servers" looks at the containers on your managed servers and offers those with a web page, so
  adding one is a tap. They are links only: your browser goes straight to the app.
- **Services is now an uptime monitor.** Watch a website (with its path, a text it must contain, or its own
  certificate), a port, a machine by ping, or a DNS name, checked every minute. Each has a bar per hour for the last
  day, and its own page with the uptime over 24 hours, 7, 30 and 90 days, how fast it answered, and every outage with
  its reason and length. A check can be changed, tried before saving, and paused. One lost answer is asked again
  before it counts as down.
- **Alerts for services say what is wrong**, and how long it lasted when it is back. Outages are in Activity too. A
  website's certificate that ends within 14 days is an alert of its own, told once.
- **DNS test.** Look up any name at your VPN's DNS, the server it asks, Cloudflare, Google, Quad9 and one of your own
  at the same time, with one sentence on what the answers mean: the same everywhere, blocked by you, internal only.
- Checks no longer need the "outside the VPN" tick: OpsDesk finds out by itself. Your existing checks carry on.
- **Everything that happened is now on the Activity page, and only there.** Update runs (with their
  logs), sign-ins, terminal sessions, file changes and settings are in one list, sorted into
  categories, with search. The history lists on Overview, Updates, Security, Settings and the device
  pages are gone; those pages link to their part of Activity instead. Devices connecting and routine
  background work are left out unless you ask for them.
- The Comfortable/Compact layout switch at the bottom of every page is gone.
- **Every part of Network is on its page.** Exit nodes and Domains could only be found in the desktop menu or by
  searching. All Network pages now have the same row of tabs, on phones too, and the overview shows both.
- **Fixed: "Valid until" on the Certificate page showed "?".** It now shows the date, and the page and its
  warnings notice a certificate that is about to expire. "Last renewal" is now "Last check", because most checks
  find that nothing is due yet.
- **Fixed: a server that gets its LAN from DHCP did not recognise it as its own.** Offering that same LAN from
  another server could have sent the VPN server's own LAN traffic through it. Networks are now read from the
  server's addresses.
- **Your containers, from the phone.** Docker, Containers lists what runs on every managed server, with crashed
  ones first. Open one to read its log as it is written, search it or save it, and start, stop or restart it.
  OpsDesk says so when a container crashes right after it starts.
- **Drive health.** Each server's Health tab lists its real drives with temperature, age and the life an SSD has
  left, and its RAID, ZFS and btrfs pools. OpsDesk warns you on the Overview and by alert when a drive reports
  bad sectors, runs hot, wears out or fails, and when a pool loses a disk. If a server lacks the tool for it,
  one button there installs it.
- The alert for 80% or 100% of a data cap is sent once, no longer again after each check of your servers.
- **Notifications on your phone.** The installed app offers to turn them on; you also find them in Settings,
  Alerts, on any phone or computer. Alerts arrive when OpsDesk is closed, open the page they are about when
  tapped, and can be acknowledged from the notification. They are encrypted for your device: Google, Apple or
  Mozilla deliver them without being able to read them.
- **Exit nodes you can rely on.** Choose for each device what happens when its exit node stops answering: block
  its internet (as before), or use this server's internet until the node is back. The Overview and your alerts
  now say when an exit node, or a server that offers its LAN, stops answering, and which devices feel it.
- **Exit nodes, chosen per device.** Network, Exit nodes: turn a managed Linux server into an exit node,
  then pick which devices use it. Nothing changes for a device until you choose one for it. This server
  is never listed: going out here stays the full VPN. If an exit node stops answering, its devices' internet
  is blocked instead of quietly leaving through this server. No new port and no change to the server's own
  traffic. Devices on the full VPN need no new config.
- **Local networks through your servers.** A managed server can also offer the LAN it is on. When several
  offer the same one, the next takes over if the first stops answering. This works together with exit nodes:
  the LAN stays reachable whichever exit a device uses.
- **Several internal domains, each with its own certificate.** Network, Domains lists them. Add a domain
  with its Cloudflare key (or leave the key empty to try the ones you saved): the key is tested on that
  domain before it is kept. Each domain gets its own Let's Encrypt certificate, renewed by itself, which
  you can download for other machines. OpsDesk answers with the right one for each name. Your current
  domain, names, key and certificate stay as they are.
- **Browse in the shared folder form opens a folder picker.** Before, nothing happened when the folder
  was empty or did not exist.
- **Sharing a folder as root works.** Choosing `root` as the owner was refused with "no user root".
- **Files on this server and on SFTP servers now use the same explorer as S3**: folder tree, right-click
  menu, drag and drop, cut/copy/paste between all three kinds of storage, keyboard shortcuts, large
  icons, details pane and search. New everywhere: create and **edit text files**, **upload whole
  folders**, and download several files or folders as **one zip with a progress bar**.
- **LAN access is only offered where it means something.** A machine that is already on the server's own
  network says so instead of offering a button, and a server without a private network (a rented one)
  no longer shows LAN settings at all. On such a server the Local network page could not be saved.
- Docker stacks say when images were last checked and, separately, whether OpsDesk has ever updated the
  stack, instead of "Not run yet" beside "just now". Image names stay in view on phones.
- **The + button follows the page**: on Files it makes folders, files and uploads, on Docker it connects a
  registry, on Network it adds a service check or an internal name, and so on. Elsewhere it adds a
  device as before. The Add page has a close button and a way back to its choices.
- Fixed on phones: long Proxmox storage details ran over the sizes, and the traffic chart cut off its
  own numbers.

- **Files on S3 work like a file explorer.** Folders open with a double-click (a tap on a phone), with back, up, an address bar you can type in, list and icon views with picture previews, sorting and search in the folders below. Select with Ctrl, Shift, Ctrl+A or a mouse box (hold a file on a phone), then cut, copy, paste, rename (F2), drag into a folder or the tree, delete, or download several files as one zip. Paste works between buckets and between S3 stores, and asks before replacing anything. A move deletes the originals only after every copy worked.

- **Progress for everything that takes time.** The button you pressed shows it is working, slower work gets a line at the top and then a note with the time so far, and uploads show the percentage, the time left, Stop and Try again. An error or result that would be out of sight on a phone is shown there too.

- **Fixed: "Allow LAN access" did nothing for a joined server.** It changed OpsDesk's saved profile, never the server, and was refused when that profile said "everything". For a server OpsDesk manages, the button now adds the one route on the server itself, at once and after a restart. Its internet connection and public services keep their own route. It refuses when the server is already on that network.

- **Tunnel type says what it is.** For a phone or computer it is only a note, so the page now says so; for a managed server it is gone.

- **Fixed on phones: tabs drawn over each other and cut-off values.** Rows of tabs scroll sideways and keep the open one in view, and long values such as a network address fit their box.

- **Fixed: the page was wider than the phone when everything was fine.** The "All systems operational" label pushed the header, the page and the bottom bar off the screen, and was slightly too wide on laptops. Except on wide screens it now says "All good".

- **Overview says so when nothing needs you.** The "Needs you" box was empty instead.

- **Installing on Android always has a way in.** When the browser does not offer its own prompt, the Install bar shows the menu steps instead, and **Install app** is in the footer of every phone page, also after the bar was closed. Inside the installed app the footer says "Running as an app".

- **Backups that cannot be restored are called that.** If this version cannot read any stored backup (for example those made before PiVPN was removed), Overview says "None usable" and Settings, Backup says "No usable backup", instead of "Never" or an old date.

- **Add a server from anywhere.** Add, Linux server now asks where the server is. **On this network** works as before. **Somewhere else** uses OpsDesk's public address, which you type in: any name and any port, sent to OpsDesk by your router or by a proxy you already run. **It can only reach the VPN port** gives one long command that carries the script and the VPN profile, so nothing has to be downloaded from OpsDesk first; it holds a private key, and its VPN access is removed if it is not used within 15 minutes. OpsDesk now serves the join script itself, so joining no longer needs the public Git server. Saving a public address opens nothing: OpsDesk stays private until you forward a port to it.

- **Fixed: the terminal would not open on Android.** With OpsDesk installed on the phone, choosing a server asked for the password and code again, then went to the home page instead of the shell, every time. The sign-in is now kept, and signing in returns to the page you asked for. In the installed app the terminal opens in the same window, with a back button.

- **Install OpsDesk as an app.** Phones and tablets now show an **Install** bar: one tap on Android, and the two steps (Share, Add to Home Screen) on iPhone and iPad. Close it once and it stays away. Chrome and Edge on a computer have **Install app** in the footer. The browser offers it only when you open OpsDesk by its name with a valid certificate, not by IP address.

- **Fixed: Settings, Backup did not list the off-site copies** when the storage server gives their dates as text.

- **A terminal on your servers, in the browser.** The new terminal icon in the top bar lists your managed servers; choosing one opens a shell in its own browser tab, over SSH through the VPN, with nothing to install. Reloading the page returns to the same shell. It needs **two-factor sign-in** (Settings, Security), ends when you sign out, and Activity shows who opened one and when. Servers added long ago with the restricted key have to be removed and added again first.

- **Every device page is now a full screen of information.** The first tab shows the last 24 hours of CPU, memory, disk and load against their limits, the updates that are waiting, the services and busiest processes, what the machine is, its VPN access and its recent activity. A phone or laptop shows its traffic, data this month, DNS lookups and connection history.

- **Pages line up and no longer have tall empty panels.** Overview, Updates, Alerts, DNS and Backup fill a main and a side column from the top. Fix this first lists the updates it is about, equal days in the update plan are one row, and on very wide screens the page stays centred instead of stretching.

- **Activity groups connection noise.** Three or more devices coming and going in a row are one line you can open, next to counts by event and by device.

- **Fixed on phones, tablets and small laptops.** Files works on a phone again, there is a navigation bar at every width (it was missing between 900 and 1080 pixels), with Files, Docker and Settings under **More**, Daily mode really hides the admin panels, service names no longer break in the middle of a word, and the Daily/Admin switch is in the footer when the header has no room for it. In the dark theme, switches that are on show their knob.

- **Every page now follows the fourth design.** Settings, Activity (grouped by day, with filters in the header), Docker, Files and each device page use the same cards, neutral buttons and header bar as Overview and Network, and a device page opens with a four-figure health strip.

- **Network page and a single 8 + 4 layout (fourth design).** Network now shows the VPN, DNS and ad blocking, your service checks, LAN access and every device connected through the VPN on one screen, with a strip of live figures on top. Overview follows the same grid: Fix this first and Then these in the wide column, Recent activity beside them, and Services, Finish setting up, Servers and Phones side by side below. Devices show three cards per row.

- **Docker stacks say which server they run on.** Each stack on the Stacks page now has a visible "on <server>" label next to its name.

- **Updates page redesigned.** Every managed server in one table: what is waiting (with security fixes marked), whether it needs a restart, how it is updated, and a **Check** or **Install** button. **Check all** refreshes every server. Below: **Update all**, the freeze periods, the **Last runs** across all servers (when, result, what changed, how long, who started it) and the next 14 days. API: `patching.runs_fleet`.

- **Overview and Devices follow the second design.** The Overview now leads with **Fix this first** (the most serious problem, what it is and a button to open it) next to **Then these** (the rest), and the right-hand column holds Server updates and Finish setting up. Devices is a four-column grid of machine cards (CPU, RAM and disk bars, state, what is pending) with an **Add a machine** tile, a **VPN only** table with the last handshake, and the filters, search, Select and Export in the header bar. Windows machines, the in-browser terminal and Remote Desktop from the mock are not built yet.

- **Docker stacks across all your servers, in one place.** The Docker tab now opens with **Stacks**: every Compose stack on every managed server, whether a newer image exists, whether it updates automatically, by itself (Nextcloud AIO) or by hand, and the result of its last run. Each stack has **Turn auto on/off** and **Update now** (it asks first; if the stack is not healthy afterwards the old images are put back), and a list of its images with the running and latest versions. Registries moved to a second tab. API: `patching.stacks_fleet`.

- **New look, from the redesign mock.** The top bar now has a count badge on each place (how many things need a look) and a click-open menu under it listing the actual devices, network parts, files stores and settings with their status; next to it are the health pill ("1 critical"), the Daily/Admin switch, Jump to and a neutral Add device button. The Overview is laid out as six vitals edge to edge (busiest CPU, fullest memory, least disk space, last backup, updates waiting, devices online), a **Needs you** list with Open and Dismiss on each row, a **Finish setting up** list (Admin), service tiles grouped as Network, Services, Storage & backups and Infrastructure with a collapsible Maintenance tools section, a Servers table with usage bars, a table of phones and laptops, recent activity as a table, and a server-updates panel (Admin). Geist and JetBrains Mono are served from the app itself (no outside requests), and surfaces use the new slate palette on every page. The WireGuard pill left the header (the Network badge shows its trouble).

- **Overview polish.** Recent activity is back on the Overview, with a different icon and colour for each kind of event (patch runs a green shield, reboots an amber reload, failures a red bell). The "All activity →" style links are now muted text with an arrow, the **Add device** button is neutral instead of bright blue, and a managed server that is sending samples now reads "Reporting" so it no longer looks like the same thing as a VPN device being "Online".

- **The Overview is a status board you can read in five seconds.** The header shows one health pill ("All systems operational" or "3 warnings") and a Daily/Admin switch; Daily shows the vitals and the top findings, Admin also opens the maintenance tools and the full findings list. Under it, four vitals (busiest CPU, most-used memory, fullest storage with its free space, time since the last backup) open a side panel with every server's figure. Below, services are grouped (Servers, Network, Services, Storage & backups, People & devices) as tiles with a status dot and a "LAN only" or "VPN" tag only where it matters; the ⓘ button on a tile opens a slide-over with its facts, recent events, and Open, Copy address and Refresh. Start typing anywhere to filter tiles, use the arrow keys to move between them, and if one source (devices, network, service checks, backups) fails only its own part shows a retry button. Dark mode uses a deeper slate with thin borders, and numbers use a fixed-width font so they do not jump when they refresh. The top bar now stays in view while you scroll.

- **Pages use the whole screen and show more.** The 1360px cap is gone: cards flow into as many columns as fit. Network and Settings open with key numbers, a card per part (status, facts, link) and recent related activity, like the Overview; DNS, VPN server, LAN access, Docker registries and Activity gained a key-numbers row.
- **The interface looks and spaces the same on every page.** The breadcrumb sits tight above its title, intro text is one size, card titles have one gap to their content, buttons no longer stretch across a card, selected filters and pills use the same accent as the main navigation, monospace text matches the text around it, and empty lists use the same placeholder everywhere. The Docker page lost its redundant "Docker" breadcrumb.
- **Files has a folder tree on the left, like a file manager.** Local, SFTP and S3 are branches you expand (servers, then folders; stores, then buckets, then folders) and click to open; the old S3/SFTP pills are gone. A new **Local** branch browses files on this server itself: upload, download, new folder, rename, delete, all confined to one folder (`files` in the state volume, or any folder you mount and point `OPSDESK_VPN_FILES` at; links out of it are never followed).
- **Copy or move files between Local, SFTP and S3, and search by name.** Select files (or use a row's menu) and choose **Copy to…** or **Move to…**, pick the destination store, bucket and folder, and optionally replace existing files. A search box on each folder finds files and folders by name below it. API: `files.transfer` and `files.search` (both take `local` as well), `local.browse`, `local.mkdir`, `local.rename`, `local.delete`.
- **Update all no longer refuses when this server runs on a Proxmox host.** If OpsDesk itself is a VM on a Proxmox host that also reaches OpsDesk through the VPN, the plan used to stop with "These hosts depend on each other". The VPN link is now only a preference: the Proxmox host is ordered before this server, this server stays last, and the plan warns that rebooting that host stops OpsDesk. Real loops (two hosts mounting each other's shares) are still refused.
- **New builds deploy themselves.** After each image is published, a runner on the server pulls it and restarts the OpsDesk stack, then waits for it to report healthy.
- **Clearer empty pages and form fields.** First-use pages (S3 and SFTP stores, Docker registries, backups, service checks, activity) now show a titled empty state instead of a bare line, and the edges of text fields and dropdowns are stronger so they are easy to see in light and dark themes.
- **Jump anywhere with Ctrl+K.** A command palette (also `/`, or the search button in the header) finds any page or device by name. There is a **Compact layout** switch in the footer for denser pages, a "skip to content" link for keyboard users, and loading pages show placeholder shapes instead of the word "Loading…".
- **Files is now a file explorer.** S3 buckets and SFTP servers share one layout: a path bar with an up button, a sortable list (Name, Modified, Size) with file-type icons, a filter, **New folder** and **Upload** buttons, drag-and-drop upload, a ⋯ menu on every row, and a side panel with the details and a preview of the selected file. Double-click or Enter opens a folder; arrow keys move between rows. S3 keeps multi-select with bulk delete.
- **The overview health banner is a compact strip.** "All good / Everything OpsDesk watches looks healthy" no longer takes a giant headline; the same strip is used for the connection header in Files.
- **Settings, OpsDesk version no longer asks where releases come from.** Updates come from the Docker image, so the Gitea server, repository, token and pre-release fields are gone; the page just shows the running version and whether a newer one is available.
- **Settings, OpsDesk version shows the right running version.** The published image always reported 3.1.0 and so offered an update even when it was the latest. The build now stamps the release version correctly (and fails if it cannot).
- **A new Docker tab is a direct Docker Hub and private-registry client.** The top-level **Docker** page is an independent add-on: connect Docker Hub with a username and access token, or any private Docker Registry v2 address with credentials (saved root-only and encrypted, tested before saving and never shown again). Browse repositories and images/tags, create repositories, edit repository settings, delete tags or repositories, and clean up old tags ("keep the newest N", keeping `latest` and tags sharing a kept image). Old `Settings → Integrations → Registry` links redirect to the new tab.
- **The runtime image no longer ships pip.** pip is used only while building the image, then removed along with ensurepip and its vendored setuptools metadata. This shrinks the attack surface and clears the old bundled-setuptools Trivy findings without carrying a package manager at run time.
- **A new Files tab handles S3 and SFTP files.** The top-level **Files** page has an **S3** client (browse buckets and folders, upload with large-file multipart, download, preview text and images, details, rename/copy/move files and folders, bulk delete, signed download links, object versions, lifecycle rules, bucket creation/deletion, access keys) and an **SFTP** client (password or private-key sign-in, host-key fingerprint confirmation and pinning, root-folder restriction, browse, streaming upload/download, preview, folder creation, rename, copy, permissions and confirmed delete). Credentials are encrypted on the server and never shown again. Old `Settings → Integrations → S3` links redirect to the new tab.
- **The container runs hardened.** The image is now built on Chainguard's Wolfi (no `apk`, curl or dig). The web interface runs as an unprivileged `opsdesk-vpn` user with no capabilities and no way to gain any, and talks to a small root helper daemon over a private socket. Both compose files drop all capabilities except the few WireGuard, the firewall and DNS need, set `no-new-privileges` and a process limit, and the host-network variant is no longer `privileged`. Startup checks warn about a missing `NET_ADMIN` or `ip_forward` and refuse `OPSDESK_VPN_AUTH=none` on a non-loopback address. The healthcheck pins the certificate instead of skipping verification, and restore downloads accept only http(s) with an optional `OPSDESK_VPN_RESTORE_SHA256`. The host-network variant needs `net.ipv4.ip_forward=1` on the host.
- **The container's filesystem is read-only.** Both compose files add `read_only: true` with small in-memory `/run` and `/tmp`, and the image adapts its firewall tools to whichever of nftables or legacy iptables the host kernel uses.
- **Settings, Security shows the container's hardening.** A new panel lists what is in effect (unprivileged web process, capabilities, no-new-privileges, read-only filesystem, IP forwarding, where the credentials key lives) and what to fix.
- **New installs keep the credentials key outside the data volume.** The installer creates `master.key` next to `.env` and mounts it as a Docker secret (`compose.secrets.yaml`), so copies of the volume do not carry it. For the host-network variant it also sets `net.ipv4.ip_forward=1` on the host, persistently. Backups still restore everywhere.
- **Updates on the container's own server no longer fails with `apt-get` not found.** The container has no package manager, so patching shows as managed through image pulls; add the host as a managed server to patch it.
- **Releases are traceable and can be signed.** Each image records the exact base image digest it was built on (the base is still always the latest), and is signed with cosign when a `COSIGN_PRIVATE_KEY` secret is set in CI.
- **Setup and LAN access explain the networks.** Setup lists every private network found on the server and warns when the VPN network you choose overlaps one; LAN access shows WireGuard's own network and your LAN side by side and warns on overlap. The README has a short walkthrough.
- **Mounts between servers are made on the real machines, and `/mnt/data` is allowed as a destination.** Inside the container, mount actions now say to add the host as a managed server instead of trying to mount in the container. The built-in ban on `/mnt/data` is gone (empty folders only unless you tick "mount over it"); set `OPSDESK_VPN_MOUNT_PROTECTED` to protect folders. The docs have a walkthrough.
- **The interface is built on a hardened, always-current Node.** The image build compiles the web interface on Chainguard's daily-rebuilt Node image instead of a fixed Node 22; the build tools never ship in the final image.
- **The ACME client is always the latest lego.** The image no longer pins lego: every build downloads the newest upstream release and verifies it against the release checksums. Certificate issue and renewal use lego 5 (existing certificates and accounts keep working), which also clears the known vulnerabilities in the old pinned build.
- **Every release image is scanned for vulnerabilities.** CI now runs Trivy on the image before it is pushed and stops the release on any fixable HIGH or CRITICAL vulnerability in the operating system packages, Python and its libraries, or on a Dockerfile misconfiguration. Accepted exceptions, each with a reason, are listed in `.trivyignore`. The build also pulls the latest base image each time.
- **Updates install all updates by default.** The install action, Update all and its rollout plan default to all updates rather than security-only, and the primary button is **Install all updates…**. **Check now** uses its own working state, so the install buttons are no longer disabled after a refresh.
- **`/app/` opens the interface.** Visiting the interface with a trailing slash — and the **Open OpsDesk** link — no longer shows Not Found.
- **Docker is the only deployment now.** The `.deb` package, host installers (`install.sh`, `uninstall.sh`, `opsdesk-vpn-setup`), systemd units and timers, logrotate config and the in-container package updater are removed. Release checks in Settings only report a newer version and show `docker compose pull && docker compose up -d`. The Move wizard now installs and restores with the Docker installer, `docker exec opsdesk opsdesk-vpn-passwd` resets the password, and CI builds, scans and pushes `ztariq129/opsdesk:latest` before creating the Gitea release tag.
- **In Docker, OpsDesk now runs in its own network with two published ports**, instead of the host's network. It is no longer privileged, does not touch the host's firewall, and does not clash with a DNS server on port 53. Put `HOST_IP=<the server's address>` in `.env`. The host's network stays available as `compose.host.yaml`; servers that already use it keep it.
- **The Docker Hub page is rewritten for new users.** It has the Compose file on the page. How to move an existing server is in the README.
- **The Docker container is now complete: WireGuard runs inside it.** It no longer needs WireGuard or systemd from the host, and `.env` is optional. One command installs or updates it: `curl -fsSL https://git.dev-ops.uk/zeshan/pivpn-ui/raw/branch/main/docker/install.sh | sudo sh`.
- **The same command moves an existing server into the container.** An existing WireGuard server, with or without the OpsDesk host package, keeps its keys, devices, addresses, port, admin account and history, and connected devices stay connected. The current setup is saved first, and the old package is turned off, not removed.
- **OpsDesk installs WireGuard itself.** On any Debian or Ubuntu machine WireGuard comes with it. Open the address it prints, create your admin account, check the public address, and press *Create the VPN*. This happens once: OpsDesk refuses it when the machine already has a WireGuard server. Or restore a backup from another server on the same page.
- **Existing servers are taken over by the update.** Their settings are copied to `/etc/opsdesk-vpn/server.conf`; clients, keys and addresses stay as they are, and nobody has to reconnect. The earlier files are left alone. Older backups can still be restored.
- **Change the server's settings in the interface** (Network, VPN server): public address, port, MTU, keepalive, and what full-tunnel devices send through the VPN. Every device's profile is updated with them, and OpsDesk lists the devices that need their new profile. If anything fails, everything is put back.
- **The one-line installer works again.** It pointed at a package repository that was never filled. It now installs the newest release after checking its checksum.
- **Fixed on Ubuntu: adding, removing or switching a device failed** with "WireGuard refused the configuration: fopen: Permission denied".
- **OpsDesk manages VPN clients itself.** Adding, turning on and off, and removing a client no longer runs an external client command. The files are the same, in the same place, so your clients, their keys and addresses do not change, and connected devices stay connected. A change that WireGuard refuses is undone completely. This is the first step of removing PiVPN; OpsDesk still reads the server's settings from PiVPN's file. Clients are no longer added to Pi-hole's host list; internal names do that.
- **Docker has one tag, `latest`.** Version tags are no longer published. The Compose file no longer needs an external client directory or command.
- **Docker: the background jobs now run.** The container never ran the jobs that a normal install has as systemd timers, so in Docker there were no alerts, history, client expiry, off-site copies, restore drills or update checks of your servers, and saved credentials were not encrypted. They run now, each on its own, also with your existing Compose file. LAN access rules are put back when the container starts, and Let's Encrypt certificates work (the tool was missing from the image).
- **Docker: a new `compose.yaml` with a `.env` file.** Settings are in `.env`, so updating the Compose file never overwrites them. It stops with a clear message when the address is missing or WireGuard is not set up (Docker used to create empty folders on the host instead) and limits the log size. `docker-compose.yml` is replaced; `docker/README.md` says how to keep your data when switching.
- **Docker: no more wrong updates for "this server".** OpsDesk looked at the container's packages. It now says it cannot update the server underneath, and how to add it over SSH. The image can also be built from a plain checkout.
- **The old interface is gone.** Its pages, scripts and styles are removed, and nothing links to them any more. Everything it did is in the interface at `/app`. Moved over in this release:
  - *Server updates* (on Devices): Update all with its plan, progress and stop, the next 14 days, and freeze periods.
  - *Backup & restore*: download a backup, and restore from a file.
  - *Devices*: Select, to turn off, turn on, end, or remove several at once, and Export CSV.
  - *Add device*: *Server by hand*, for a server you reach with your own SSH key, user or port.
  - *S3 storage*: upload files.
  - Left out: the headlines, top lists, traffic chart and setup checklist of the old Overview, and its search box.
- **The Alerts page is redone.** Email, ntfy and webhook are one row each, with a switch, *Send test* for just that one, and their fields only while you edit them. What you hear about is grouped, in plain words, and each switch saves at once. Limits for servers and history are out of the way below.
- **Problems on the Overview open the place to fix them.** Updates, reboots and containers open the server's Updates tab; an unused device opens its VPN access.
- **Available updates show without a dry run.** Each server's regular check now refreshes its package lists first (at most every 3 hours), so it no longer says "up to date" from old lists. Opening the Updates tab looks again when the last check is over 10 minutes old. *Install security updates…* shows what will change and asks once.
- **Smoother and lighter.** Pages cross-fade, a page you have opened before appears at once, cards and buttons respond to touch, and live changes read only the device that changed.
- Sign-in, first-run, invite and alert-link pages have the same look as the rest. Acknowledge links in alerts sent before this release no longer work.
- **Saved passwords and keys are now encrypted.** The mail password, ntfy token, webhook address, S3 and registry credentials, AI key, Cloudflare token, update source token, two-factor secret and the SSH key for managed servers are encrypted (AES-256) where OpsDesk saves them. What you saved before is encrypted by itself within a couple of minutes of updating. The key is a separate root-only file, `/etc/opsdesk-vpn/master.key` (in Docker, in the state volume), and is not in backups. Going back to an older version afterwards means entering these credentials again. Not covered, because WireGuard and the web server have to read them: the VPN keys and the TLS key.
- **Alert emails: the sign-in name and the sender name are now separate.** The form only said *User name*, so a display name like "OpsDesk VPN" could end up as the mail sign-in and every email was refused. A saved display name is now used as the sender name, and OpsDesk signs in with the From address. When the mail server refuses the sign-in, the message says so in plain words. Choosing *SSL/TLS* in the new form works.
- **Updates work on servers without `unattended-upgrades`.** *Install security updates* failed there with "No such file or directory: /usr/bin/unattended-upgrade". It now installs exactly the packages you confirmed with apt. Applying a policy with automatic updates installs the missing package, since nothing would run at night without it.
- **The Updates tab shows what the check found.** Each package's old and new version, and what updating it restarts, were missing.
- **OpsDesk now opens the new interface.** The main address and signing in take you to it, and it has its own *Sign out*. The previous interface is still there: *Previous interface* at the bottom of each page opens it at `/old`, and its account menu has *New interface* to go back. Its other pages keep their addresses.
- **The new interface has its new look.**
  - **Layout:** a top bar with icons, the WireGuard state and *Add device*; on a phone, the places move to a bar at the bottom.
  - **Overview:** what needs you is in a panel on the left (on top on a phone); key numbers, devices and recent activity are beside it.
  - **Devices:** each device is a card with an icon for its type (phone, laptop, server, router, TV and others), its state, and CPU, memory and disk bars. With more than 12 devices the page uses compact rows.
  - **Colours:** calm slate surfaces in dark and light, with a soft blue only for buttons, links and bars, so warnings and problems are what stands out.
  - **Settings and network pages:** each section is its own panel.
  - **Fixed:** the device Health tab drew its chart and cards at a fraction of the page width.
- **New interface: device page Shares tab completes the device page.** Managed devices now have a *Shares* tab (`/app/devices/<id>/shares`) listing every folder the machine shares or mounts, with Check now, Details (`/etc/fstab` and export lines), confirmed Remove (no data deleted), and Add a mount (folder browser, drive space, exact plan preview and background apply tracked live via `job` events). Every action for a single device now lives in `/app/devices/<id>`, and the fallback link to the old interface is removed.
- **New interface: device page Updates tab and live update/reboot jobs.** Managed devices now have an *Updates* tab (`/app/devices/<id>/updates`) with pending packages, dry-run preview before installing security or all updates, reboot now / schedule / cancel, policy assignment and editor, keep-own-updates or adopt, Update all wave, container stack auto toggles and updates, pre-patch snapshots and rollback, Proxmox VE host management (live node/storage/guest stats, guest power, snapshots, backups and guest identity), check now, re-pin and remove from management. In-progress updates and reboots travel as live `job` stream events without polling.
- **Alert emails are now designed HTML emails.** Each one shows a coloured *Alert*, *Resolved* or *Test* chip, the title, the message, and the one-tap actions as real buttons (Acknowledge, Restart WireGuard, Open the device). Underneath are the server and time, and links to OpsDesk and its alert settings. The plain-text version comes with it, for mail apps that don't show HTML. Every value is escaped, and only http(s) links become buttons.
- **New interface: device page VPN access tab.** Any device with a VPN profile now has a *VPN access* tab (`/app/devices/<id>/vpn`) with its QR code, `.conf` download, one-time invite links (create/revoke, shown once), live traffic rate from the stream, enable/disable, display name, device type, owner, note, place label, full/split tunnel, LAN access, expiry, monthly usage cap, traffic history chart (24 h / 7 d / 30 d) and remove. VPN-only devices no longer link back to the old interface.
- **New interface: device page tabs, Health and Activity.** Each device page (`/app/devices/<id>/<tab>`) now has section tabs. *Health* (managed devices) shows plain SVG charts for CPU, memory, disk and load over 1 h, 24 h and 7 d, active alerts with Acknowledge, live top processes, watched services, disks and the device's alert rules and pause. *Activity* shows the device's latest events inline and links to the full timeline filtered to it.
- **New interface: Settings, with Backup & restore, Certificate and OpsDesk version.** `/app/settings` lists each part with its state, live: *Backed up*, *Last backup is old*, *Off-site copy failing*, *Valid*, *Expires soon*, *Up to date*, *3.1.60 available*. **Backup & restore** lists your backups with Verify and Restore (it says what a restore replaces and asks first), the off-site copy settings, restore from an off-site copy, the weekly restore drill (run it now and follow its progress live), and moving to a new server. **Certificate** shows the certificate, Renew now, and the renewal email and Cloudflare token. The token can be set, tested or removed, but it's never shown. **OpsDesk version** checks, installs (the page comes back by itself after OpsDesk restarts), rolls back, sets automatic installs and says where releases come from. Uploading a backup file to restore still opens the current interface.
- **New interface: Activity and Alerts.** At `/app/activity`, one timeline of actions, alerts and changes, newest first, that fills in live. Filter by kind, device or time range; each row opens the device it is about, and a device link can open the timeline already filtered. *Reports* has the monthly patching compliance report (with CSV), the AI audit with live progress while it runs and its past reports (with Markdown download), and the monthly usage export. At `/app/settings/alerts`: where alerts go (webhook, ntfy, email; saved tokens and passwords are never shown, only replaced or removed), which events send an alert, a test alert with the last delivery, the defaults for managed devices, how long history is kept, and the devices that override the defaults or are paused. Each managed device page has a small *Alert rules* section for its own rules and for pausing alerts. Service checks and data caps are still edited where they were.
- **New interface: Security and Integrations.** `/app/settings/security` turns two-factor on (the QR code and setup key are shown once while setting up), confirms it, shows new recovery codes once, turns it off with your password, lists signed-in browsers, signs out everywhere and shows recent sign-in events. `/app/settings/integrations` is the index for **S3 storage** (connections, buckets, access keys, folders, lifecycle rules, versioning), the **container registry** (connections, repositories, tags, previews and clean-up) and the **AI assistant** (provider, key, models, nightly audit, token budget and a test call). Writes go through `/api/v1`, the parts update live with no reload, disruptive actions confirm in the page and name what changes, and saved API keys, registry tokens, S3 secret keys, two-factor setup keys and recovery codes are never sent back by a read.
- **New interface: Network.** At `/app/network`, four parts in one place. *VPN server* shows WireGuard's state, port and devices online, restarts it after a confirmation, and shows the profile new devices get. *DNS* is now the single page for every DNS setting, which used to be spread over six: ad blocking (lists, nightly update, pause, allow list, "is this site blocked?"), upstream servers, internal names, and what VPN devices use, with a one-click fix for devices still on other DNS. *LAN access* turns access to your LAN and device-to-device access on or off, per split-tunnel device. *Services* lists your checks with live up/slow/down, and "Test a host now" is on the same page. A WireGuard status pill in the header shows the same state everywhere, and everything updates live without a reload.
- **New interface: Overview.** At `/app`, the Overview shows a server-computed health headline ("All good" or how many things need you), Needs attention rows that open the device or page that fixes each finding (with Dismiss and Restore), four key-number tiles (devices online, live traffic ↓/↑, servers needing attention, updates pending), devices needing attention at a glance, and recent activity with device links. Everything updates live from the stream with no reload or polling.
- **New interface: one Add button.** At `/app/add`, pick what you're adding. A *phone or laptop* gets a VPN profile, shown as a QR code, a download and an optional one-time invite link. A *Linux server* gets one command that joins it to the VPN and makes it managed. *Already on the VPN* lets you pick a device to make it managed. Adding a server finishes only when its first sample is in, then opens the new device. You never land on a half-ready page.
- **New interface: Devices.** At `/app/devices`, your phones, laptops and servers are in one list. A server on the VPN is one device, not a client plus a machine. Filter by Needs attention, Servers or Phones & laptops, or search. Each device page has one state that every part of the page agrees with: *Waiting for first sample* right after you add a server, then *Live*, *Needs attention* (with which limit), *No recent sample* or *Unreachable*. Phones show *Online*, *Offline*, *Never connected* or *Turned off*. The state is worked out on the server and updates live, with no reload. Charts, processes and settings still open in the current interface for now.
- **A new interface is on the way.** This release lays the groundwork, with no change to the pages you use. Each core action is now available at `/api/v1`, a versioned JSON API that the new interface and the planned Windows app will use, behind the same sign-in. A first shell of the new interface is at `/app`: five places (Overview, Devices, Network, Activity, Settings) and one Add button, each linking to the current page until it's rebuilt.
- **The join command uses the server's LAN address.** It used the address in your browser, which is often an internal name that a machine only resolves once it's on the VPN ("Could not resolve host"). The command now uses the server's LAN IP, the same address the VPN profile connects to.
- **The join command now works on machines without sudo.** A minimal Debian install has no `sudo`, so the command shown under Add a host failed with "sudo: command not found". It now pipes into plain `sh`. Run it as root, or as a user who can sudo: the steps that need root use sudo then.
- **Add a server that isn't on the VPN with one command, Tailscale-style.** Updates → Add a host → *A machine that isn't on the VPN yet*: give it a name and run the command shown on the machine. The command runs the generic `bin/opsdesk-join` script from this release in the public repository, which holds no address, key or secret. It installs WireGuard, gets its own split-tunnel profile once with a single-use code that lasts 15 minutes, joins the VPN and enrols for updates over it. There is no file to copy and no fingerprint to compare. Before, such a machine needed a hand-copied `.conf` file, and an invite link is no use without a browser. The client's invite section now says so.
- **One page per machine.** A machine's page now has everything about it in one scroll: health and live charts, then the folders it shares or mounts, then updates and maintenance (pending updates, reboot, containers, snapshots and Proxmox guests, policy and history). The Machines list shows each machine's update state next to its CPU, memory and disk. Old Patching host links open the machine page; **Updates** in the menu is now just the fleet-wide work (Update all, adding hosts, calendar, compliance).
- **A simpler menu: six places, each page in one of them.** Overview · Clients · Network (VPN server, Network, DNS, Services) · Machines (Machines, Updates, Mounts) · Activity (Activity, AI audit) · Settings (Alerts, Sign-in security, Backup & restore, Certificate, OpsDesk updates, AI assistant, S3 storage, Registry). The old Server page is split up: its status and WireGuard restart are **VPN server** under Network, while **Certificate** and **Backup & restore** (now with Move at the bottom) are pages in Settings; it has no tab bar any more. "Patching" is called **Updates**. Old links (`/server?tab=backup` and the rest) take you to the new pages. Keyboard jumps: g m Machines, g u Updates, g s VPN server.
- **Proxmox: manage a Proxmox host from OpsDesk.** A Proxmox VE host in Patching now has a Manage page: node CPU, memory and load, storage use, and every guest with live CPU and RAM (refreshed every 15 s), the enrolled host it is, its last backup and whether a backup job covers it. From there you can start, shut down, reboot or stop a guest; take a snapshot (with a note, RAM optional), roll back or delete the snapshots OpsDesk made; and back a guest up now. Rebooting or stopping the guest that runs OpsDesk asks for its name. New alerts: a Proxmox storage over 90% full, and guests without a backup from the last 7 days.
- **Updates no longer fail with "Gitea download failed: HTTP 404".** Before installing, the updater downloads the version you are running so it can roll back; when that release had already been pruned (only the newest 3 were kept, and a busy day of releases removes it), every update failed. Now the update goes ahead, saying a failed install can restore the backup but not reinstall the old version, the running version is fetched while it is still published, and the newest 30 releases are kept.
- **Patching: compliance at a glance and a monthly report.** The Patching page shows the share of hosts that meet their security SLA (security updates applied within the policy's "pending too long" days, 3 by default), with overdue and unreachable hosts named; each host page says whether it is within the SLA and when updates were last applied. Patching → Compliance opens a monthly report of what was patched, when, and whether a person or OpsDesk did it, including reboots, failures and rollbacks, with a CSV download.
- **Patching: a maintenance calendar, freeze periods, and a warning before a scheduled reboot.** Patching → Maintenance calendar lists the next 14 days: update windows, scheduled reboots, snapshot clean-ups and the end of a canary soak. Add a **freeze** (dates and a reason, e.g. a launch week): OpsDesk then starts no automatic updates or reboots, pauses the automatic updates it manages on each host and turns them back on when the freeze ends. Manual updates and reboots still work, but ask for a reason, which is logged. 30 minutes before a scheduled reboot, your alert destinations get "<host> reboots in 30 min" with a **Postpone 1 h** link that works once.
- **Patching: "Update all" follows the dependencies between your hosts, and can go in waves.** Pressing Update all now shows the plan first: the order, and why each host is where it is. Hosts that use another's shares, or run as a Proxmox guest, go before the host they depend on; this server is always last. The plan warns which mounts a reboot interrupts and which guests a Proxmox reboot stops; after a share's host comes back, its consumers' mounts are checked and remounted if stale. Two hosts that depend on each other can't be ordered, so the plan says so instead of starting. Tag hosts as **canary** on their page: they update first, then a 24-hour soak; if a canary fails or breaks, the rest never start and you get an alert. Otherwise the main wave runs on its own, each host in its update window (or press "Start main wave now").
- **Patching: a Proxmox snapshot before every update, and a rollback when it goes wrong.** A Proxmox VE host in Patching now lists its guests on its page, and each enrolled host that is one of them is suggested by MAC address (confirm or correct it on the host page). Once confirmed, OpsDesk takes a snapshot `opsdesk-pre-<date>` before installing updates — if the snapshot fails, nothing is installed. A clean update keeps the snapshot for 3 days (your choice, 1–30) and then deletes it; a failed update, a broken service afterwards or a host that doesn't come back keeps it until you **Roll back** (type the host name; the page says what is lost) or delete it. RAM can be included for VMs. Snapshots OpsDesk did not make are never touched, and a guest Proxmox cannot snapshot (for example one with a passed-through disk) is named with the reason and patched as before.
- Internal: added a contract test for every core operation, a JSON serialiser for operation results, and refreshed the architecture docs with the target plan (no visible change).
- **One-tap alert actions: alerts now carry signed links that act without opening the panel.** Every alert (email, ntfy, webhook) includes **Acknowledge**, plus the action for that alert — **Restart WireGuard** (tunnel down), **Retry off-site copy** (off-site failing), **Run restore drill** (drill failed), **Start Update all** (patching alerts). ntfy gets buttons, email gets URLs, the webhook gets `links`; each link opens a confirm page (`/act/<signed token>`, valid 24 h, no login needed) and only the button POST runs it. Acknowledged alerts stay quiet until they clear; every run is in the Action log.
- **Unattended restore drill: every week the newest off-site backup copy is downloaded and read back in full** (every manifest checksum) to prove it would restore — nothing on this server changes. Server → Backup & restore shows the last result and a "Run restore drill now" button; the outcome is in Activity, and a failed drill fires a "Restore drill failed" alert (on by default) until a drill passes.
- **Server → Move: a one-command way to move OpsDesk to a new server.** The wizard takes a fresh backup, stores it in the off-site S3 bucket and shows a single line to run as root on a new Debian/Ubuntu VPS — it installs OpsDesk VPN and restores the old server's clients, keys, DNS and settings. The download link is valid for one hour; `opsdesk-vpn-setup --fresh --restore=<url>` does the restore part.
- **Off-site backups: a failure clears once a sync succeeds again**, even when there is no new backup to upload (only an old copy to prune). A one-off TLS timeout to the S3 endpoint no longer leaves "off-site backup failing" set for days — and the alert clears with it.
- **Patching: "Reboot now" on this server no longer says it is back before it restarted.** The local host's boot id is recorded before the reboot, like a remote host's, so the watcher waits for the new boot and then refreshes the status — the server doesn't keep showing "Reboot" after a restart.
- **Patching: waits out another apt process instead of failing on the lock.** A dry run, refresh or install now retries `apt-get update` for up to 90 seconds while apt-daily, a concurrent refresh or a previous run holds the apt lists lock, instead of immediately showing "Could not get lock … held by process …".
- **Off-site backups: the Backup tab warns when the destination bucket has versioning off** — deleting an off-site copy there cannot be undone. The warning links to the S3 page, where versioning is one switch.
- **Patching: a stopped "Update all" leaves no lingering card either.** Stop now clears the batch card on the next page load, like a finished run; the outcome is in Activity.
- **Clients API carries raw counters, and `created` its time zone.** `/api/clients` rows include `rx_bytes` / `tx_bytes` alongside the formatted strings, and the config-created time is rendered with its zone (e.g. `GMT`).
- **HSTS is no longer sent on an IP-address origin**; with a self-signed certificate on `https://<ip>:8090` browsers ignore it anyway.

- **Patching: stop a running "Update all", and a record of every run in Activity.** A Stop button on the batch card finishes the host it is working on, skips the rest (and the reboot phase), and writes "Update all stopped on request" to Activity. Finished runs now leave one Activity line ("Update all finished — alpha: done (8 packages updated); …") instead of a card that lingers for the rest of the day.
- **Patching: the list says what will happen, not "careful".** Pending updates that are likely to disturb a host now carry the consequence beside them ("reboot likely", "restarts sshd", "restarts containers", "restarts WireGuard", "reboot for kernel") instead of the unqualified "careful: N stack" badge.

- **Patching: the "Update all" card clears itself when the job finishes.** It no longer sits on the page for the rest of the day with a stale progress bar; the list is clean again as soon as the run completes. The unexplained "careful: 1 stack" badge is gone from the host list (the detail is still shown where it can name the package).

- **Installer hints fit a root login.** Messages from the installer and `opsdesk-vpn-setup` show the next command without `sudo` when you are logged in as root (a minimal Debian has no sudo), and with it only when you came in through sudo.

- **The Overview is useful when all is well.** Below Needs attention it now shows traffic for the last 24 hours, one bar per hour (hover a bar for the amount and the device that used most of it), with the 24-hour total and the busiest hour. Under it, News: the latest headlines from BBC Technology, BleepingComputer and Hacker News, fetched in the background every half hour, so the page never waits for them. A feed that cannot be reached is named; set `OPSDESK_VPN_NEWS=0` to turn headlines off.

- Internal: removed unreferenced documentation screenshots and the finished Clients, host-monitoring and core-separation task briefs (no visible change).

- **Every fact shows once.** A pass over every page removed status that was repeated:
  - **Network** keeps only its own settings: LAN access, client-to-client and the connection test. The network map, the status chips and "Where devices connect from" are gone (all three repeated the Clients page or the switches below them), and so are the per-client "No LAN access" badges and the "Currently: on" line that restated a tickbox or switch.
  - **Overview:** the headline card appears only when it adds something (all clear, or what could not be checked); when things need doing, the Needs attention list and its count are the headline. The 2/6 ring, the machine cards and table (the Machines tile and page cover them) and the Recent events list ("OpsDesk did this" now links to Activity) are gone.
  - **Machines** and **Services** drop their tiles, which only counted the rows below; the heading says how many need a look. **Clients** drops the Needs action tile in favour of the filter chips, with a new "Expiring soon" chip.
  - **DNS** and **Server** hide their in-page tabs where the sidebar already lists the same sub-pages (they stay on phones and with the sidebar collapsed); the Server page states the uptime once; and the open page's own sidebar badge is hidden, since the page shows the same number.

- **Slow page reports say where the time went.** The browser's report of each page now splits the wait before the first byte into waiting, DNS, connecting, TLS and the request itself, so a lag can be traced to the browser's name lookup, the network or the server from the log alone.

- **Pages no longer wait for DNS.** Every page's navigation checked whether DNS for VPN clients was answering, and that check asked for example.com with a 3-second timeout, so whenever the DNS service or its upstream was slow or down, every page could take 3 to 6 seconds (and showed a false "not answering" alert during an upstream outage). The check now asks the DNS service a name it answers itself, so it takes milliseconds, a stopped service is noticed at once and a hung one within a second; the navigation badge never waits for it at all, and the DNS page reads the status once and only rewrites internal names when they have changed. Pages also load their scripts in parallel on a first visit or after an update, instead of one import level at a time.

- **Publish a service is removed, and OpsDesk no longer depends on nginx.** It ran an nginx reverse proxy on ports 80/443, which could take those ports from other services on the server (such as Docker). Upgrading stops and removes the OpsDesk proxy unit, its config and its list of published services. nginx itself stays installed (`apt autoremove` removes it if nothing else needs it), and a stock `nginx.service` that the previous release stopped stays stopped.

- Internal: the test suite is grouped by domain (clients, DNS and network, backup, updates, overview and UI, alerts and services) instead of one file per feature; it covers the same code as before, and tests the split had dropped were carried over (no visible change).

- **DNS is fast again on Windows.** Blocked sites were answered "no such name", which Windows takes as a reason to ask its other network adapters' DNS servers. The VPN blocks those, so Windows waited about 11 seconds on each blocked lookup, and pages full of ads and trackers felt slow. Blocked names are now answered with an empty address (0.0.0.0 / ::), which every device accepts at once; nothing about what is blocked changes, and the counts on Overview and DNS still add up. The log now warns when a device keeps asking for the same blocked name, the sign of this kind of problem.

- **Clients page cleanup.** The client that makes "Needs action" is now marked on its card ("Reconnecting · 4 today", "Old key · 300 d", and a coloured edge), and when only one kind of problem is listed the whole tile opens that filter. Search, Sort and Group by share one row; the All/Online/Offline/Disabled switch and the filter chips share the next, at the same height, and each chip shows how many clients it matches (chips that match nothing are hidden). Download and upload use one colour each everywhere: summary tiles, cards, the client's usage chart and the Activity charts. The 24-hour sparkline has one fixed, full-width spot at the bottom of every card with its peak, and the divider above the traffic figures stays inside the card. The public endpoint reads "from Home 198.51.100.7" with a labelled "Name place" / "Rename place" link instead of a pencil. Offline, never-connected and disabled cards are muted and drop the empty "Now" column, while "Seen 12 min ago" stays easy to read. The bulk-select box now appears over the device icon on hover, keyboard focus or once a selection has started, so name and IP get more room. Online cards show the last handshake ("handshake 45 s ago"), kept current from the live stream.

- **Overview tidied up.** The hero banner stays, the duplicate Needs-attention tile is gone, the empty Needs-attention/all-good strip only appears when something needs attention, and Open alerts only shows when there are alerts. The Machines tile leads with the machine count and puts CPU and memory in its subline; key-number tiles and machine cards line up evenly (cards fill the row on desktop), and right-column headings line up with the left. Repeated automatic actions are grouped (for example "Updated OpsDesk 5× today") and lists are capped to a handful of rows; client online/offline flapping is grouped in Recent events. Recent-event severity filters now apply immediately with no Apply button and matching count badges; tiny top-list sparklines are replaced by a clear bar and right-aligned figure, the two machine top lists are removed (with a compact table only when more than five machines are watched), and stray clipped text at the bottom-left is gone.

- **UI responsiveness: a slim top activity bar and clearer progress.** Page navigations and user-visible requests now show a thin progress bar at the top of the page after a short delay (background health, timing, live and polling requests stay quiet), the sticky app bar picks up a subtle shadow when scrolled, and client/dry-run sheets show skeleton rows while loading. Long-running jobs — OpsDesk updates, Update all hosts, AI audit, mount setup/removal, onboarding and reboots — show a visible progress indicator; the design-system Components page includes the new progress styles. All of it is progressive, CSP-safe and off under reduced motion.

- Internal: AI settings and audits, the Overview, the live stream, navigation badges, and live rates go through the core operation layer; the guard allow-list is now empty (no visible change).

- Internal: host monitoring, alerts, insights, and the activity feed and minute collector go through the core operation layer (no visible change).

- Internal: mounts, updates, service checks, and the health pill go through the core operation layer (no visible change).

- Internal: patching actions go through the core operation layer (no visible change).

- Internal: server, network, backup, off-site copy, and S3 actions go through the core operation layer (no visible change).

- Internal: DNS actions go through the core operation layer (no visible change).

- Internal: invite actions go through the core operation layer (no visible change); remote key discovery no longer blocks on passphrase-protected keys.

- Internal: client actions go through the new core operation layer (no visible change).

- AI assistant: OpenCode Go works. Go refused every request without a conversation ID (HTTP 400 MissingSessionID); OpsDesk now sends one per audit. Errors from the AI endpoint now show the provider's own message, and saving settings no longer clears the loaded model list (it is only cleared when the provider, endpoint or key changes).


- AI assistant: OpenCode keys no longer fail with HTTP 403. OpenCode's Cloudflare blocked Python's default user agent before reading the key; OpsDesk now identifies itself on every outbound request (AI, alerts, registries, updates).


- **Patching no longer fetches external vulnerability feeds, and CI is build-and-release only.** The CVE/KEV feed cache, annotations and exploit badges are gone; patch plans keep risk badges, restart expectations and reboot debt. GitHub/Gitea Actions now only build, package-test-free release and publish images; local `scripts/ci.sh` remains for development checks without the dependency audit. Monitoring got safer and quieter: metric samples no longer block live VPN rates, public acknowledge links are rate-limited, hosts can pause alerts or choose silent/per-topic ntfy overrides, retention limits and database size are configurable on Machines, the host chart updates live and has a Chart data table, and Activity can filter a host's alert history. `history.db` now uses versioned per-component migrations (`schema_migrations`), clients list helpers and patching pure rules moved out of the large blueprints, and local tests enforce inline-style and text-token rules with a desktop/phone light/dark visual-check script.

- **Timing in the log, to find lag.** Every request's duration is in the access log, requests over a second get a warning, and the browser reports how long each page took to appear (first byte, the server's share, the network's share, ready, loaded), actions slower than a second, and minutes where the page was too busy to respond. The logs show where slowness comes from; nothing is stored.

- **Machines whose SSH is not on port 22 can be added.** Onboarding asks the machine which port its SSH server listens on and checks the key there, so a machine where port 22 belongs to something else (a container's SSH, for example) enrols instead of being refused. Adding a host by hand has an SSH port field, and every connection, key check and install command uses that port.

## 3.1.0 (2026-12-15)

The first big release since 3.0: OpsDesk VPN now looks after the machines around your VPN, not just the VPN itself. Every change since 3.0.1 is listed below; the highlights:

- **Overview as a command centre:** a health banner, live key numbers with 24-hour trends, what needs attention, machine cards with CPU, memory and disk, and a feed of what OpsDesk did on its own.
- **Clients:** every device is a tile with what it uses inside, a details pane per device, invite links that expire instead of config files, clients that switch themselves off on a set date, bulk actions, CSV export and monthly data usage with caps that warn but never disconnect.
- **DNS built in:** ad blocking and internal names from dnsmasq, with no AdGuard Home needed. Query and block counts, pause blocking, allow a site from a lookup, nightly list updates, and every upstream asked at once so one slow server never holds a device up.
- **Machines and patching:** live monitoring with alerts you can acknowledge from the notification, OS and container updates per host (each stack either updates or it doesn't), update windows, reboots with live progress and a daily summary.
- **Services:** uptime checks for anything on the VPN or LAN, with alerts when one goes down or comes back.
- **Backups and storage:** off-site backups to S3, and network mounts with the free space shown before you pick a folder.
- **Security:** two-factor sign-in with recovery codes, a list of signed-in browsers with "sign out everywhere", and sign-in activity.
- **AI audit (optional):** bring your own Anthropic, OpenCode (Go or Zen) or OpenAI-compatible key and get a read-only report on the whole VPN estate, on demand or nightly. Secrets are removed before anything leaves the server, and it cannot change anything.
- **Reliability:** pages recover by themselves after the laptop sleeps or the sign-in expires, updates no longer drop connected VPN clients, new installs keep internet access after a reboot, and updates that need a new package install it instead of rolling back.
- **Getting around:** a grouped sidebar that collapses to an icon rail, search and actions anywhere (Ctrl/⌘-K), keyboard jumps (`g` then a letter) and badges for problems on any page.

Upgrading: install the package over 3.0.x as usual, or press Update in the app. Everyone signs in once more after the upgrade (sessions now carry the two-factor state). DNS for VPN clients is now served by the built-in dnsmasq, so AdGuard Home is no longer needed.

### All changes

- **Row menus close properly.** A device's "⋯" menu now closes when you click elsewhere, press Esc or choose an item, and only one is open at a time.

- **New installs patch everything by default.** The default patching policy installs all OS updates, not only security updates (existing policies keep their setting).

- **Clients: every device is a tile.** Name, state, where it connects from, and what it uses now, today and this month are inside each device's own tile, in a grid on desktop and one column on phones; opening a device's details no longer squeezes the list into one letter per line.
- **A host is never sent an empty patching script**, and a host whose live metrics keep failing is logged once, not every few seconds.

- **AI assistant: the API key never follows a redirect.** If a custom endpoint redirects to another address, the key is no longer sent there.

- **The action log can no longer be forged with a line break.** A line break typed into a name or message is now turned into a space before it is written, so one action is always one log line (the sign-in history on the Security page is read from that log).
- **A malformed security token is refused cleanly.** A form or request carrying a non-ASCII CSRF token used to end in a "Something went wrong" 500 error with a traceback in the journal; it now gets the normal "CSRF token missing or invalid" 400.
- **Client names can no longer end in a hidden new line.** The privileged helper's name checks (clients, backups, zones, mounts, patch times, interface and share names and similar) accepted a trailing line break, which could slip into a config file or a file name; they now reject it.
- **Invite links work for one browser only.** If two browsers opened the same one-time invite link at the same moment, both were given the config; now only the first is.
- **AI assistant hides bare WireGuard keys too.** Keys that appear in plain text (for example in `wg show` output, such as `private key: …`) are now removed before anything is sent to an AI provider, not only keys with a recognised field name.
- **Mounts: complete phone paths.** Source and destination paths now wrap on narrow screens instead of being squeezed beside their mount status.
- **Server details: clearer phone layout.** Labels in server status rows now keep a stable width on narrow screens, avoiding awkward breaks around “Open this app at.”
- **Machines: full mobile meter labels.** CPU, memory and disk percentages now wrap clearly on narrow phones instead of clipping the meter text.
- **Package description updated.** The `.deb` package description now refers to built-in DNS with ad blocking instead of AdGuard Home.
- **Page changes no longer re-request the app's own files.** The vendored script and the home-screen icons listed in the app manifest were never cached, and are now kept for a year like the rest, so moving between pages costs no extra requests to the server.
- **Closing a browser tab no longer fills the log with a traceback.** When a browser drops a live-updates connection, the server log now gets one short line instead of a full "Socket error processing request" error.
- **Pages refresh themselves after you come back.** Returning to a tab after the laptop slept (or after more than 20 seconds away) now refreshes Clients, a client's details (also in the desktop details pane, which never updated before), Machines, a machine, DNS, Patching, Mounts and Updates, without touching a form you have typed in or a dialog you have open.
- **Buttons show they are working, and failures say so.** Every button that starts an action on the server now shows a spinner at once and cannot be pressed twice (including the Clients on/off switch, Needs-attention dismiss, DNS, Network and Updates buttons, and plain forms). A lost connection or a timeout now shows "Could not reach the server" or "The server took too long to answer" instead of a bare browser message.
- **Polling no longer stalls.** A mount being set up keeps checking for as long as it takes, even if the app restarts meanwhile, instead of reloading into an error page; the "Update all" and reboot watchers no longer pile up requests or sit silently after the sign-in expires; the machine page keeps updating live after a refresh.
- **Live updates come back after a sleep.** Returning to a tab after the laptop slept or the network changed no longer leaves the page frozen: a silent connection is noticed within 40 seconds and reopened, coming back to the tab or the network reconnects at once, and the Overview refreshes after a long absence. Streams left behind by a sleeping browser no longer use up the server's live slots.
- **An expired sign-in sends you to the sign-in page** instead of leaving a page that quietly stops updating, and no request can keep a page waiting for more than a minute.

- **Pages that quietly fall back now log why.** When a client page, the patching onboarding page or the update-source check cannot read its data, the journal says what failed.

- **Restore and certificate problems are logged.** A failed backup restore (with traceback) or failed rollback, an unreadable DNS zone state or certificate record, and a failed app restart request now appear in the journal.

- **SSH to managed hosts, off-site copies and small file errors are logged.** Failed or slow SSH operations (host, operation, exit code, time), off-site backup copy failures (once per streak, with a line when it recovers), a missing `opsdesk-remote` script, unreadable search index, failed QR generation and database journal fallbacks now appear in the journal.

- **S3 and Docker registry failures are logged.** Failed or slow requests to S3 storage, Docker Hub and registries are written to the journal with the endpoint, HTTP status and time taken.

- **AI assistant failures are logged.** Provider errors (HTTP status, endpoint, time taken), crashed audits and tools that could not read their data are written to the journal; slow AI requests are noted.

- **More failures show up in the logs (patching, updates, mounts).** Patching collection and reboot checks (once per failing host, with a line when it recovers), update-all steps, update checks, service checks, and mount setup/removal steps now say in the journal what failed and on which host.
- **Failures show up in the logs.** Helper commands that fail or take over 5 s, hosts whose monitoring samples fail (once per streak, with a line when they recover), alert deliveries that fail and unreadable alert settings are now written to the journal.
- Patching, Mounts and alert-test timestamps now consistently use the app clock source.
- Fixed the scheduled-reboot form interpreting the entered time in the server's time zone instead of the managed host's own time zone.
- Fixed the Clients list showing a stale "Other DNS" badge for up to a minute after a bulk DNS rewrite.
- Fixed a corrupt stored monitoring sample or rule crashing the Machines pages; it now falls back to empty data, and expired acknowledge tokens are pruned on time.
- Fixed automatic updates checking the real wall clock instead of the app clock when deciding whether it is inside the overnight window.
- Fixed acknowledged-link tokens being validated against the real time instead of the app clock, which could accept an expired token when the two differed.
- Fixed a failure while evaluating machine alerts turning a successful metrics collection into a false "host down" state.
- Fixed opt-in per-run patching summaries being skipped when a run finished in the same second as the previous alert evaluation.
- Fixed off-site backup pruning and Restore from S3 only looking at the first 1,000 objects in the bucket; they now follow S3 listing pages.
- Fixed S3 file sizes using KB/MB labels for binary units; they now use the same KiB/MiB formatting as the rest of the app.
- Fixed S3 bucket usage counts exceeding the 100,000-object cap when a listing page was larger than the remaining allowance; the count and size now stop at the cap and mark the result incomplete.
- Fixed release notes sometimes showing the changelog of a newer patch release whose version started with the same digits (for example 1.2.30 instead of 1.2.3).
- Fixed the daily update check not retrying after a temporary network failure until the check interval had passed.
- Fixed the "Update available" alert staying active in the alert count after it had been sent once for the latest version.
- Fixed a failed DNS reachability check aborting the rest of the minute collector (alerts and backups verification); it is now treated as the server being down and logged.
- Fixed LAN-access and internal-DNS actions showing misleading guidance when the network or DNS status could not be read; the helper's error is now shown, and DNS saves refresh the Overview tile immediately.
- Fixed "Allow this site" wiping the rest of the DNS allowlist when the current DNS status could not be read; it now refuses with the real error instead.
- Fixed the off-site backup failure alert staying silent when the helper could not list automatic backups; the error is now recorded and feeds the two-day failure alert.
- Fixed cancelling a scheduled reboot failing with a generic error page instead of showing why the host refused it.
- Fixed the "next run" time showing tomorrow when the current time is exactly at the start of the update window.
- Fixed scheduled reboots being marked done up to a minute early (and showing hours of downtime): the watcher now waits for the scheduled time and counts downtime from it.
- Fixed disk alerts claiming 24-hour growth on a non-root filesystem when only the root disk is sampled.
- Fixed the Activity page showing an error when a link asked for a month beyond the end of the supported calendar (`9999-12`).
- Traffic today and this month now follow the server's local calendar and clock, so the Clients summary, CSV export and Overview agree near midnight and in non-UTC time zones; the 7/30-day activity chart also labels days correctly outside UTC.
- Fixed SQLite connections leaking in long-running processes and test runs: history, patching, monitoring, service-check and mount databases now close cleanly.
- **AI assistant works with OpenCode Go keys.** A Go subscription key was refused with HTTP 403 because only the pay-as-you-go address was tried; OpenCode now tries both `https://opencode.ai/zen/v1` and `https://opencode.ai/zen/go/v1`, and accepts model names written as in the opencode CLI (`opencode-go/deepseek-v4.1-flash`).
- **AI assistant settings rebuilt in two steps.** *Connect* saves the provider and key, checks the key and lists only the models it can use (for OpenCode it also works out whether the key is Go or Zen and shows which); *Models and schedule* then offers those models in dropdowns.

- **Fewer slow lookups.** With more than one upstream DNS server, every query now goes to all of them and the first answer wins, so one slow or lossy upstream no longer makes clients wait for a retry.
- **Monthly data caps that warn but never disconnect.** Each client can now have an optional monthly data cap in GiB on its page. When it reaches 80% or 100% of that month's usage, OpsDesk sends an alert once for each threshold (the alert can be turned off under Alerts), resets on the first of the next month, and never switches the client off. Activity's monthly table and CSV also show each client's cap and percentage used.

- **Activity: monthly data usage for all clients, with CSV export.** Activity now has a month-by-month table of every client's received, sent and total traffic, with links to the previous month, this month and a **Download CSV** file. The CSV has the client, month, raw byte counts and readable values, so it opens cleanly in a spreadsheet.

- **Per-client data usage on each client page.** Every client page now shows its total data used this month and last month, with a day-by-day bar list for each (received, sent and total). Months and days follow the server's time zone and include any DST change, and the numbers come straight from the stored one-minute traffic samples.
- **Clients page: cleaner table and phone cards.** Device names, IPs, states and traffic numbers now show in full on desktop instead of being cut off, and the reconnects column is two short lines. The Online now figure is large and readable. On tablets and when the details pane is open, the least important columns (month, tunnel, reconnects, from) drop out instead of squeezing the rest. On phones each device is a card with its name, IP, state, current speed and today's traffic, with the ⋯ menu in the corner.
- **AI assistant groundwork (phase 1).** OpsDesk can now hold your own AI provider settings (Anthropic, OpenCode or an OpenAI-compatible endpoint) in a root-only file on the server, with provider connectors and a redaction layer that strips keys, tokens, passwords, invite links, command lines and WireGuard endpoints before any tool result could be sent to a model. Nothing is bundled and nothing on any machine is changed.

- **Settings → AI assistant: your own provider, models and nightly audit.** Add an Anthropic, OpenCode or OpenAI-compatible API key on the new AI assistant settings page, choose the models for audits and the nightly run, set a token budget and optionally turn on a nightly audit (off by default). The key is kept root-only on this server, shown only as "saved" plus its last 4 characters, and never sent to the browser or logged; the list of models can be loaded live from the provider, and **Test** sends one tiny request and reports reply time, model and token usage.

- **AI audit: a read-only report on the whole VPN estate.** The new AI audit page (under Activity) runs an audit in the background with **Run full audit**; a live progress list shows the read-only tools as they run (VPN status, clients, DNS, certificate, backups, updates, machines, patching, mounts and the existing Overview findings), and nothing on any machine is changed. The report ranks findings critical / warning / info, with evidence to expand, why it matters and a suggested fix that links to the OpsDesk page where you can act. Past reports are kept, can be opened and downloaded as Markdown, and a stop at the 40-tool-call or token budget limit is stated plainly. Before anything leaves the server, keys, tokens, passwords, invite links, command lines and WireGuard endpoints are redacted, and each tool call is written to the action log (name and result size only).

- **Nightly AI audit alerts only on new findings.** When the nightly audit is on, it runs once a day and sends an alert through your existing alert destinations (webhook, ntfy or email) only for findings that were not in the previous report. It has its own switch under Alerts and stores a report even when no alert destination is configured.

- **The new AI audit and AI assistant pages are in the navigation.** AI audit sits under Activity and AI assistant under Settings in the sidebar, with both also in the phone More sheet.

- **Overview: machine health bars from live monitoring.** Each machine card now shows CPU, memory and disk-usage bars with their percentages (coloured green, amber or red by threshold), from the existing monitoring data — so a spiking CPU or a nearly full disk is visible straight from the Overview. The Machines tile adds the fleet's average memory beside average CPU, and an unreachable machine reads "Not reachable since …" with the error. Without monitoring data the card still lists pending updates, reboots and the last check.

- **Overview: top lists, trends and live numbers.** The key-number tiles now carry a small 24-hour trend line where history exists (traffic per hour, devices online per hour, average machine CPU, and DNS queries per day for the last 7 days), each labelled with its peak. A right-column top-10 list shows the busiest devices today with a 24-hour sparkline, bar and traffic total, plus machines by CPU and by memory with their current percentage and 24-hour sparkline (falling back to devices by traffic this month before monitoring is enabled). The live traffic tile keeps updating from the existing stream without extra polling.

- **Overview: machines, what OpsDesk did, and recent events.** The Overview now has a machine card for this server and every patching host — OS and uptime, pending updates and security fixes, a reboot needed (with how long it has waited), the last check, container stack chips and a clear "Not reachable" state with the error. A right-hand "OpsDesk did this" feed lists the automatic work from Activity (updates installed, container stacks updated, reboots completed, expired clients) with machine and age. Recent events shows the latest entries with a severity pill and machine/device chip; the Info / Warning / Critical checkboxes filter the list and stay in the URL (and the 5-second live refresh keeps the filter).

- **Pause ad blocking, and allow a site from the lookup.** When a site breaks, pause blocking for 5 minutes, 1 hour or until tomorrow (DNS → Overview or Ad blocking); it turns itself back on, and "Resume now" ends the pause early. When "Is a site blocked?" says yes, an **Allow this site** button adds it to the allowlist in one click.

- **Off-site backups to S3.** The helper can now hand a stored backup's archive to the app on
  request (`backup-read`): the bytes the app copies to a bucket come from the helper, never from
  the app reading `backups/` itself.

- **Off-site backups to S3.** On Server → Backup &amp; restore, "Also copy each automatic backup to S3" picks one of your S3 connections, a bucket, a prefix and how many copies to keep there. After each automatic backup the archive is uploaded (the helper reads it, the app uploads it), a failed copy is retried on the next check, and old copies beyond the setting are removed. Each backup shows an Off-site badge (copied / failed / not copied), and "Restore from S3" downloads a chosen copy into the normal preview, so nothing changes until you confirm. An "Off-site backup failing" alert fires after two failed days (on by default on the Alerts page).

- **Mounts: see the free space before you pick a folder.** The new-mount page now lists every real drive on the chosen Source and Destination server (mount point, device, size, used, free and a usage bar) and highlights the drive that holds the folder you picked. It updates when you change the server or folder, works for this server and for remote hosts, and without JavaScript the "Show drive space" button does the same.

- **Two-factor sign-in, signed-in browsers and sign-in activity.** A new Sign-in security page (under Activity) turns on optional two-factor sign-in: scan a QR code with an authenticator app, confirm one code, and get 8 one-time recovery codes (shown once, kept only as hashes). Signing in then asks for the 6-digit code after the password; each code works once, and a recovery code works once too. Codes are standard TOTP (RFC 6238, one step of clock drift allowed). The same page lists the browsers signed in (browser, IP address, last seen), has "Sign out everywhere", and shows recent sign-in events. Failed sign-ins and failed codes are rate-limited per address, and each repeated lockout lasts twice as long as the last. Locked out? On the server run `sudo opsdesk-vpn-passwd --disable-2fa`. Everyone is signed in again once after this update.
- **New Services page under Network.** Add a check with a name, target (an internal name or IP), port, type (TCP connect or HTTP/HTTPS status) and expected status, tick "External target" only if it lives outside the VPN subnet and LAN, then watch its state (Up, Slow or Down), response time and 24-hour uptime. Each check can be run immediately or removed, and the demo shows all three states.

- **Service checks now run every minute in the background.** Targets on the VPN or LAN can be checked by TCP connect or HTTP(S) status, their minute results are stored as hourly counts for a 24-hour uptime, and an outage and its recovery alert through the existing Alerts rules (a new "Service check stopped answering" alert is on by default). Targets outside the VPN subnet and LAN are refused unless marked external. The page to add and watch them comes next.

- **Updates no longer drop VPN clients.** Installing a release used to flush and rebuild the firewall rules and restart DNS, cutting every client off for a moment. The firewall chains are now swapped in one step, and DNS is only restarted when its settings changed. The live activity feed works again.

- Fixed: in the Docker image, Machines showed a mounted folder instead of the container's own disk as "root".

- **Overview: a command centre.** The Overview now opens with a health banner — a ring gauge showing how many checks are OK, a plain headline naming the worst problems and buttons to open alerts or all machines — followed by five key-number tiles (devices online, traffic now, DNS queries and blocking, machines, and findings by severity). Needs attention is now a list of rows with a severity pill, subject and age; the device table has moved to Clients where it belongs, and the setup checklist stays tucked away until opened. Each block loads independently: if one source is unreadable, that block says so and the rest of the page still renders.

- **Internal names work on any domain.** The internal DNS zone is no longer fixed: when you turn on internal names you type the domain you want (for example `int.example.com`), and the DNS names, the wildcard certificate and the address the app redirects bare IPs to all follow it. The domain is saved in the config and can only be changed while internal names are off. Existing installs keep the zone they already use.

- **Machines: alerts that explain themselves, and acknowledge links.** Per-host alert rules with fleet defaults cover CPU above 90% for 3 min, memory above 90% for 5 min, disk above 85% warning / 95% critical, load above 2× vCPUs for 5 min, a failed watched service and an unreachable host for 3 min. Messages name the top process, memory use, disk mount/usage or error. Acknowledge in the app, from an ntfy action button, or from a webhook link that opens a one-time expiring public page (hash-stored token, GET shows a button, POST acts); acknowledged alerts stay quiet until they clear and fire again. Every alert opens and closes an Activity entry with its time span and who acknowledged it. The demo backend includes a CPU-spiking host with a hot process, a nearly full disk and an unreachable host.

- **Machines: live host updates and the fleet overview.** A host page subscribes to the existing `/api/stream` with its host id; the shared sampler takes a fresh metrics sample every 10 s for watched hosts only and stops when nobody is watching, updating tiles, processes and services in place without a new poll. The Machines overview lists the fleet worst first with state, CPU, memory, disk, a 24 h CPU sparkline and how long a down host has been down, with fleet alert defaults.

- **Machines: live host monitoring, starting with the metrics op and host page.** The existing minute collector now takes a small `metrics` sample from this server (in-process) and every patching host (over SSH with connection sharing, in parallel, 20 s timeout), keeps 48 h of minute samples, 90 days of hourly summaries and the latest processes/services/mounts in `history.db`, and shows a new `Machines` page and host page (`/machines/<host>`) with CPU, memory, disk and load tiles, a server-rendered SVG chart for 1 h / 24 h / 7 d with fleet average and threshold lines, top processes and service chips. A down host keeps its last good sample greyed out with the error and age.

- **Clients page redesigned around useful information.** Desktop is a dense, sortable table with sticky headers: device type/name/owner/note, VPN IPv4 and IPv6, state with duration, the public address plus an editable place name, live down/up rates with units, today and this-month traffic with a 24 h sparkline, connection quality (reconnects, longest gap, last handshake), tunnel and DNS state, and a quiet actions menu (QR, invite, download, rename, enable/disable with confirmation). Selecting a row opens a details pane with a 7-day usage chart with axes and units, sessions with duration/from/data, DNS query and blocked counts, and config details including key age. The four summary tiles now show online names, today and month totals with the top device, and links for every “needs action” category. Phone keeps the compact rows and opens the existing sheet. Search, filters, sorting, grouping, URL/localStorage state, keyboard shortcuts, bulk actions, notes, owners and the last-seen fix are kept.

- **Clients page: subtle live moments and a friendlier empty state.** When a device comes online its status dot gives one soft ring (600 ms) and the row reads "Online · just now"; when it goes offline its rate bar fades to zero over a second. Summary tile numbers cross-fade instead of jumping (no counting animation), and all of this is off under reduced-motion. A fresh install with no clients now shows "No devices yet", a big Add client button, and the three-step Install WireGuard → open the invite link → done explainer instead of an empty table.

- Fixed: setup failed on systems without `/etc/sysctl.d` (minimal Debian installs). Every release is now install- and upgrade-tested in clean Debian 13 before it is published.

- **Clients page: act on many devices at once, and export CSV.** Select clients with `x`, a long-press or a checkbox and a sticky action bar offers Enable, Disable (with a confirmation listing the names), Set expiry, Rewrite DNS to this server, Export CSV and Remove (type the number selected to confirm). Each client's outcome is logged, and one toast reports what worked and what did not, including partial failures. The CSV export has name, IP, type, owner, note, created, last seen and traffic this month per device.

- **Patching → Containers: each stack either updates or it doesn't.** One "Updates automatically" switch per stack replaces the protected/unprotected wording and the "Update all unprotected stacks" button. "Update now" appears only when a stack that updates automatically has a newer image, and the section says plainly whether everything is up to date. Nextcloud AIO shows "updates itself", and a stack with a `.no-auto-update` file says so instead of offering a switch that would not stick.

- **Clients page: sort, group, filter and keyboard navigation.** Sort by Name, Last seen, Traffic today or Created; group by device type, owner, where from or tunnel type into collapsible sections with counts; filter with the segmented control plus chips for Temporary, Other DNS and Never connected. Search matches name, note, owner, IP and type. All of it works without JavaScript through the URL query string, and the chosen sort, group and filters are remembered in this browser and applied before the first paint. Keyboard shortcuts: `/` focuses search, `j`/`k` move between rows, `Enter` opens the client sheet, and `x` starts selecting (never while typing).

- **Clients page: a live summary strip and activity at a glance.** Four tiles sit above the list: Online now (count plus the names that just came or left, for 30 seconds after it happens), Busiest right now (the device using the most bandwidth this second, with its live rate; the tile links to its row), Today (total transferred and the top device), and Needs a hand (temporary clients expiring within 3 days, devices never connected since they were created over 7 days ago, configs using other DNS, and disabled-but-expired devices; each opens the matching filtered list). Every row now has a slim live rate bar scaled logarithmically from the shared `/api/stream` updates, next to a server-rendered 24-hour sparkline; the list no longer polls.

- **Clients page rows that say what a device is and how it is doing.** Every client now has a device-type icon (phone, tablet, laptop, desktop, server, router, TV or other), guessed once from its name and confirmed with a small picker in the client sheet. The sheet also edits a one-line note and an owner (both escaped and capped at 120 characters). Rows are server-rendered (so they work without JavaScript) and show state in words ("Online · 2 h", "Seen 5 h ago", "Never connected", "Disabled"), only the badges that apply (temporary/expired, LAN only, other DNS, new), and a friendly "where from" group label (Home, Office, Mobile network, Local network) with the raw address in the tooltip and sheet. Quick actions on hover/focus and an overflow button on touch give QR code, invite link, download, and enable/disable; disabling now asks for confirmation first, while enabling needs none. The Network page's "Where devices connect from" panel uses the same labels.

- **Patching shows what an update really means.** The install sheet now lists the known CVEs each pending package fixes (with severity), flags updates that fix a vulnerability CISA lists as exploited in the wild, and shows what will need a restart: services and containers running outdated libraries, and whether a reboot is likely. Updates to SSH, libc, the kernel, networking, Docker and similar get a "careful" badge with the reason. Hosts that run a newer kernel than the one installed show how many days a reboot has been waiting, with a "Needs attention" warning after 14 days (adjustable, or off, in the policy) and a critical one for an exploited CVE. CVE data comes from Debian, Ubuntu and CISA, is fetched by the OpsDesk server only, is cached and dated, and if it is missing the sheet simply looks as before. Matching is by package version, so a few CVEs may be missed or over-counted.

- **Client list keeps "last seen" across a WireGuard restart.** After the interface restarted, the Clients list showed "never" for devices the Overview knew had connected hours earlier, because WireGuard forgets the current handshake when it restarts. Both pages now use the later of the current handshake and the history database's last seen (which survives restarts); "Never connected" appears only when neither exists.

- **Invite links instead of files and screenshots.** On a client's page, "Invite link" makes a one-time link that lasts 1 hour, 24 hours or 7 days. Send it (Copy or Share) and the person opens it on the device that will use the VPN: the page shows that client's QR code and a Download button there, then the link is used up. The link can be reloaded for ten minutes if a scan fails. The admin sees the full link once, when it is made; afterwards the page shows when it expires and whether it was used. Creating a new link revokes the old one, and disabling or removing a client revokes its link. Only a hash of the link's token is stored, and the public page loads nothing from other sites. The Add client form can make a link at the same time, and opens the new client's page with it ready to copy.

- **Clients can expire on their own.** A client's page has an "Expires" setting: Never (the default), in 1, 7 or 30 days, or a date and time. When that time passes, the minute check switches the client off (it is not removed) and records "Client expired" in Activity, with a new "Client expired" alert on by default. The clients list shows "Temporary · 3 days left" while it lasts and "Expired on …" afterwards, and an expired client is not counted as an offline problem. Turning an expired client back on asks for a new expiry or Never in the same step. The Add client form can set an expiry too.

- Desktop-sized text: from tablet width up, body text is 14 px (was 17), page titles 26 px (was 34), and tiles, lists, inputs and buttons follow; phones keep their larger, zoom-free sizes. Every size now comes from one type scale, so it stays consistent.

- Smaller buttons: 40 px high with 15 px text (44 px on touch screens), sized to their label on wider screens instead of stretching across the page. Fixed: the sidebar's section headings showed as large bold titles in 3.0.48; they are small labels again.

- Fixed: in the icon rail the sidebar section headings showed as overflowing text instead of hiding; the sidebar also scrolls now when sub-pages make it taller than the window.

- **Keyboard jumps: press `g`, then a letter.** `g o` Overview, `g c` Clients, `g n` Network, `g d` DNS, `g p` Patching, `g s` Server, `g a` Activity — without ever firing while you are typing in a field. The shortcuts are listed in the Ctrl/⌘-K palette.

- **Version, update and account at the bottom of the sidebar.** The footer now shows the OpsDesk VPN version, an “Update available” link when a newer release is waiting, and who is signed in with a Sign out button. On phones the same footer sits at the bottom of the More sheet.

- **Server and DNS tabs in the sidebar.** When you are on Server (Status / Certificate / Backup & restore) or DNS (Overview / Ad blocking / Internal names / Clients), its tabs appear as indented links under the sidebar entry, with the current one marked — on phones they are in the More sheet too.

- **Sidebar or icon rail, your choice.** On wide screens a button at the bottom of the sidebar switches between the full sidebar and the narrow icon rail; the choice is remembered in this browser. In rail mode, hovering or tabbing to an icon shows its name.

- **Collapsible sidebar sections.** Each section heading (Home, Network, Machines…) is now a button that folds its pages away; the choice is remembered in this browser, and the section you are currently in always stays open. Without JavaScript all sections are open as before.

- **Sidebar badges: problems visible from any page.** Clients shows how many devices are online (e.g. 3/5); Patching counts hosts with updates pending; Mounts and DNS show “!” when a mount is in error or DNS for VPN clients is not answering; Alerts counts active alert conditions; and “OpsDesk itself” shows “update” when a newer release is available. Badges appear in the sidebar, the icon rail, the phone tab bar and the More sheet, are read out by screen readers, and update live while you work.

- **DNS: how many queries, and how many were blocked.** The DNS overview shows queries and blocked queries today, and the last 7 days with a bar per day and the share blocked. Counts only: dnsmasq logs queries to memory (`/run`, root only), and every minute the collector counts them and empties the log; no name is ever stored.

- **DNS page in tabs and tiles.** Overview (status tiles: DNS answering, domains blocked, lists updated, internal names, devices using it; "Is a site blocked?"; upstream servers), Ad blocking (lists, nightly update, allowlist), Internal names (zone, records, LAN hosts, apply to clients) and Clients (DNS for new clients, rewrite existing configs). Each save returns to its tab. Fixed: in 3.0.44 an unclosed allowlist box hid everything below it; a test now renders every tab and checks its tags balance.

- DNS page: a switch to update the ad-blocking lists every night (on by default; off means only "Update lists now" changes them), shown next to "Lists updated". The list, allowlist and upstream boxes now use the full width of the page.

- Fixed: on a server that resolved its own lookups through AdGuard Home, the switch to the built-in DNS stopped AdGuard before downloading the blocklists, so ad blocking started empty ("Temporary failure in name resolution"). Setup now downloads them while the old DNS still works and tries again once the new one answers. A failed list now says whether a last copy is kept or nothing is blocked from it yet.

- **Fixed: updating from the app failed and rolled back when a release needs a new package** (3.0.42 needs `dnsmasq-base`: "dpkg -i failed: dependency problems"). Updates and rollbacks now install with apt, which brings new dependencies along (refreshing apt's package lists once if it does not know them yet) and can put an older version back. Updates from local releases allow exactly the packages the new release depends on, and still refuse anything else.

- **Docker: DNS for VPN clients works in the container too.** The image now includes dnsmasq; the container sets up DNS at start (ad blocking and internal names on the host's VPN address, new clients pointed at it the first time) and refreshes the blocklists daily. Port 53 on the VPN address must be free on the host.

- **DNS for VPN clients is built in: ad blocking and internal names without AdGuard Home.** OpsDesk VPN now runs its own small DNS server (dnsmasq, a standard Debian/Ubuntu package) on the server's VPN address only. It blocks ads, trackers and malware from maintained lists (HaGeZi Multi PRO by default; LIGHT, ULTIMATE and StevenBlack are one tick away, or add your own https:// list), refreshed daily, with an allowlist for sites that break and an "Is a site blocked?" lookup on the DNS page. Internal names (`<client>.int.demo.example`, the server's own name, your LAN hosts) work as before. Every change is checked by dnsmasq before it goes live and undone if DNS stops answering; a list that fails to download keeps its last copy. Upgrading switches over by itself: AdGuard Home is stopped (left installed; removing OpsDesk VPN starts it again), the DNS service starts, and on the first setup new clients get the server's VPN address as their DNS. Existing devices keep their DNS line until you use "Fix client DNS" and re-import. The DNS column now says "this server", "other DNS" or "own DNS" from each device's config; there is no query log or per-device statistics any more. The AdGuard connection form, AdGuard settings page, AdGuard health and the AdGuard TLS option are gone.

- Tests: one test now checks that every page and API refuses a visitor who is not logged in, and one that every form refuses a missing CSRF token, replacing eleven single-page copies and covering routes that had none.

- **New installs: VPN clients reach the internet, and keep reaching it after a reboot.** The tunnel could connect while clients reached nothing past the server (the WireGuard app shows "92 B received"): a hardening drop-in that sorts after an earlier one (seen: `/etc/sysctl.d/99-zz-base.conf` with `net.ipv4.ip_forward = 0`) switched forwarding off at boot. Setup now writes `/etc/sysctl.d/99-zzz-opsdesk-vpn.conf`, which sorts last, and says which file was overriding it; the firewall unit switches forwarding back on at every start, and its own chains now carry the internet forward and NAT rules for the VPN subnet, so a reboot without iptables-persistent no longer loses them. The health pill says "No internet for clients" instead of "WireGuard up" while forwarding is off. Purging the package removes only its own drop-in.

- **Mounts tab: set up, check and remove shares.** After the review, "Set up this mount" now does it: on the source it installs the NFS or Samba server if missing, shares the folder with the destination's VPN address only and, when a firewall is active, opens the port for that address alone; on the destination it installs the client, creates the folder, adds the mount to /etc/fstab (backed up first; or mounts once) and checks that it answers. A failure at any step undoes what was done, on both machines. The mount's page follows the work as it happens, shows what each side did, and has Check now and Remove; Remove unmounts first, then takes the share away, and never deletes data. Samba shares are read and written as the folder's owner and no longer touch Samba's global settings. Folders such as /usr, /var or /home themselves are refused as destinations. Browsing and planning against a managed server (not this one) also failed before; it works now.

- **One way to connect a service, calmer lists and a status line.** S3, Registry, AdGuard Home and the update source now share one form: address, username, token, a "More options" fold, and a matching "Forget this connection…" fold. Each is tested before (or, for AdGuard Home, right after) saving, and the result shows as a message on the page, so what you typed is kept when something is wrong. The update source no longer saves an address that cannot be reached (tick "Save even if the test fails" to override). Docker Hub is chosen by leaving the registry address empty. S3 and Registry say what they are and how to start when nothing is connected yet. The Overview begins with one line: "Everything's fine" or "N things need you", which jumps to "Needs attention".

- **Faster page changes.** Browsers no longer show "Looking up homeserver…" on every click: the server keeps connections open between clicks, and scripts are cached like the stylesheet, so moving between pages downloads nothing again. The DNS, Network, Server and "OpsDesk itself" pages open instantly on repeat visits (slow background checks refresh behind the page instead of making you wait). Details and timings in docs/SPEED.md.

- **Search and actions anywhere (Ctrl/⌘-K, or the magnifier in the header).** Type to jump to a page, a client, a managed host, an S3 connection or bucket, or a registry connection or repository; or run an action: add a client, check all hosts, update all…, download a backup, new S3 or registry connection, restart WireGuard (which still asks first). Arrow keys, Enter and Esc work; it loads only the first time you open it. Buckets and repositories appear once you have opened their connection; the search never calls out to S3 or a registry.

- **Navigation that groups the app.** The sidebar now has small section headings (Home, People & devices, Network, Machines, Storage, Activity) with the current page highlighted, and shrinks to an icon rail on narrower screens. On a phone the bottom bar is five items (Home, Clients, Network, Machines, More); More opens a sheet with everything else, grouped the same way. "Updates" is now called "OpsDesk itself". A Mounts entry appears under Machines once that tab exists.

- Registry: an empty repository now says so ("This repository is empty"), shows the exact `docker tag` / `docker push` commands to fill it, and points to deleting it; the overview of a connection links empty repositories the same way.

- Fixed: deleting a tag on Docker Hub from the Registry tab failed with a server error. A test now checks every registry client offers the same functions.

- Reliability: the history database runs in WAL mode with a 10-second busy timeout, so the web app and the collectors writing at the same moment wait for each other instead of failing with "database is locked"; pages reuse one connection instead of opening a new one per request.

- **The network map moved to the Network tab**, live as before, with a new **Where devices
  connect from** panel: devices grouped by the public address they dial in from (home, an
  office, a phone network), biggest group first, with how many are online. The Overview is
  now tiles, what needs attention and the device list.

- Overview: the "Traffic, last 24 hours" chart is gone. The page is tiles, what needs attention, the network map and the devices; per-device charts stay on each device's page.

- **Registry: every image on one page.** A connection's page shows totals (repositories,
  images, storage) and each repository with all its tags inline: size, push and pull
  dates, architectures, digest, which tags are the same image, and a delete link.
- **No secrets in the Docker image, enforced.** The pipeline scans the built image before
  pushing (`packaging/scan-image.sh`): tokens, private-key material, app state,
  credentials files, git history, and secrets in the environment or build history fail
  the release.

- **New Registry tab.** Paste a Docker Hub username and access token, or connect any
  private registry (Gitea, Harbor, GHCR, registry:2) by address and credentials:
  - **Repositories:** list (pulls, last update, private), create and edit description and
    privacy on Docker Hub; on other registries a repository appears with its first push,
    and you can add names a registry doesn't list.
  - **Tags:** size, push date, architectures, digest, and which tags are the same image;
    delete one with confirmation. On standard registries deleting removes the image, so
    the page says which other tags go with it first.
  - **Clean up old tags:** "keep the newest N" (latest and anything sharing a kept image
    are always kept), previewed before deleting.
  - **Delete a repository** with its tags (type the name to confirm).
  Credentials are stored root-only on the server and never shown or logged.

- **Docker image.** `ztariq129/opsdesk:<version>` and `:latest`, built and pushed by the
  release pipeline (needs the `DOCKERHUB_TOKEN` secret). It runs on the VPN server with
  the host's network and WireGuard paths mounted: see `docker-compose.yml`. Same
  bundled Python and pinned dependencies as the .deb; the first start prints the one-time
  link to create the admin account (`docker compose logs opsdesk`).

- **AdGuard Home settings page** (DNS → AdGuard Home settings): protection on/off;
  upstream, bootstrap and fallback servers with mode and timeout, plus "Test them first";
  blocking mode, answer lifetime, rate limit and exceptions, DNSSEC, IPv6 answers; cache
  size and lifetimes, optimistic cache; filter lists (on/off, add, remove, update now,
  update interval); Safe Browsing and parental control; query log retention and hiding
  client IPs. Every change goes through an allow-list in the root helper.
- **Updates page tidied.** Status and "Check now" first (with "Update to …" when a newer
  release exists, and its notes); the automatic-updates switch; newer local packages to
  install; older versions folded under "Earlier versions" with a confirmation before a
  rollback (the separate "Roll back to <cached version>" block is gone); a short history;
  the update source folded away.

- **Automatic updates.** A switch at the top of the Updates page: when on, the newest
  release installs between 03:00 and 05:00, preferring one already on the server
  (`/srv/opsdesk-vpn-releases`) over a download, with the same checksum, backup, health
  check and automatic rollback as the buttons. A release that fails is not retried.

- **Fresh server in one command.** `sudo opsdesk-vpn-setup --fresh` on a new Debian/Ubuntu
  server installs WireGuard (unattended), installs AdGuard Home and configures it
  without its wizard (DNS only on the VPN address, admin page over the VPN only, encrypted
  DNS-over-HTTPS upstreams, no rate limit for VPN clients, credentials stored root-only for
  OpsDesk), then sets OpsDesk up. Optional: `OPSDESK_VPN_WG_PORT`, `OPSDESK_VPN_HOST`,
  `OPSDESK_VPN_SUBNET`, `OPSDESK_VPN_USER`.
- **Create the admin in the browser.** Until an admin exists, every page leads to a
  welcome page that creates it. It only works with the one-time link the setup command
  prints, so whoever finds the address first can't claim the server
  (`sudo opsdesk-vpn-passwd` still works).
- DNS column: LAN-only (split tunnel) devices such as servers show **own DNS** instead of
  "bypassing": they keep their own resolver on purpose.

- **Overview polish.** The four status tiles come first; "Needs attention" actions are
  small links instead of a column of big buttons; the network map groups **Servers · LAN
  only** and **Devices · full tunnel** under headings (each group stays in name order, so
  nothing jumps around).

- **Update all.** The Patching list offers *Update all…*: security or all updates on every
  host that has them, one host at a time with this server last, optionally followed by
  reboots where needed, again one at a time, each only after the previous host is back
  (and the job stops if one doesn't come back). Hosts whose plan includes Docker engine
  packages are skipped with a note, since those need your explicit OK on the host's page.
  Progress shows live on the list and survives a page reload.
- **Daily summary.** Each morning after 08:00 the alert destinations (ntfy, webhook,
  email) get one message: "All N hosts up to date" or "2 of 5 hosts need attention", with
  one line per host, worst first. Turn it off on the Alerts page.
- OpsDesk waits up to 30 s for its listen addresses at startup, so it no longer fails
  once and restarts when the LAN address arrives late after a reboot.

- **New S3 tab.** Paste a link to any S3 endpoint or bucket (RustFS, MinIO, AWS…) with its
  keys and manage it from OpsDesk:
  - **Buckets:** list with versioning and rule counts, create (optionally keeping old
    versions), size on demand, delete when empty (type the name to confirm).
  - **Files:** browse folders, upload (up to 5 GB per file, streamed), new folder,
    download, delete with confirmation.
  - **Lifecycle:** rules that delete files after N days, old versions after N days and
    unfinished uploads after N days, for the whole bucket or a folder.
  - **Access keys** (RustFS/MinIO admin API): a key per app limited to chosen buckets,
    read-only or read-write; the secret is shown once and not kept; revoke with a typed
    confirmation.
  Connection keys are stored root-only on the server and never shown or logged.

- **Status you can trust.** Every check records the host's boot id and boot time. Between
  full checks, OpsDesk asks each host for its boot id every 5 minutes: if a host was
  rebooted some other way (its console, Proxmox, a power cut) or stopped answering, it is
  checked again straight away, so "reboot required" and "unreachable" update within minutes.
  Such reboots appear in the host's history as "Rebooted outside OpsDesk (up since …)".
  Host pages show **Up since**; the host list marks checks older than an hour as **old**.
  Saving a policy now re-checks the host too.

- Host pages show a `/boot` bar only when `/boot` is its own partition (on most hosts it is a folder on the system disk, and the bar just repeated it).
- **Your choice for hosts that already update themselves.** When a machine already has its
  own update setup, its Patching page now asks plainly: *Let OpsDesk manage it* (you review
  first; same behaviour, nothing installed or rebooted when you switch) or *Keep its own
  setup* (nothing on the machine changes; OpsDesk keeps checking and reporting). The
  review page says in plain words what the machine does now and what switching changes.
- Reading that setup was wrong on Ubuntu/Debian hosts: it showed "OS updates off" for hosts
  that install updates daily (it missed `APT::Periodic::Unattended-Upgrade`, ignored
  `50unattended-upgrades` and override files such as `52unattended-all-upgrades`, and read
  commented-out lines), and showed `${ROOT_ROOT:-/opt/docker}` instead of `/opt/docker`.
  Timers written with `OnCalendar=*-*-* 00/4:…` now read as every 4 hours.
- **Reboots show live progress.** After *Reboot now* the host page shows "Rebooting …" with
  a timer and steps, checks the host every 5 seconds, and reloads with fresh status when it
  is back. A reboot no longer reports "failed" because the host closed the SSH connection:
  the host now reboots 5 seconds after answering, and a dropped connection counts as sent.
  "Back" means the host answers from a new boot (its boot id changed), not just that it
  answered before going down.

- **Adding older machines works.** The patching script that runs on a managed host used
  syntax only Python 3.14 accepts, so enrolment failed on hosts with Debian's or Proxmox's
  own python3 ("multiple exception types must be parenthesized"). It now runs on Python
  3.9 and later, and a test keeps it that way.
- **Patching pages tidied.** The host list has a compact filter with counts and a round
  Add button; machines that answer SSH but aren't managed yet are listed under "Ready to
  add". The host page groups everything into short sections with small buttons; disk
  space shows % used and GB free with a green / amber (80 %) / red (90 %) bar for `/` and
  `/boot`; re-pin and remove moved to a Maintenance section at the bottom.

- **Add a host in one step.** Patching → Add host now lists your VPN devices; pick one and
  paste a single command on it. It works once, only from that device, and expires after
  15 minutes. The page follows along by itself, checks the machine's SSH key against what the
  machine reported (no fingerprint to compare by hand), adds it agentless and runs the first
  update check. The previous ways (by address, with an existing SSH key, by hand, Join the
  VPN) are under **Other ways**.
- Phone tab bar: nine tabs fit (labels shrink instead of spilling off the screen).

- **Patching tab (phase 2: the VPN server).** Hosts list and host page for
  this server's OS updates: pending packages with current → new versions and
  security marking, reboot-required packages, held/excluded packages, last
  automatic run, and run history — collected every 30 minutes
  (`opsdesk-vpn-patch.timer`) into new `history.db` tables, never on page
  load. Manual security/all updates run behind a dry-run confirmation (the
  run stops if the plan changed, if dpkg is locked, or on Docker engine
  packages without the explicit tick; exclusions are held only for the run).
  The policy editor (off/security/all, daily window, automatic reboot,
  excluded packages, notify thresholds) writes
  `/etc/apt/apt.conf.d/51opsdesk-patching` and the `apt-daily{,-upgrade}`
  timer drop-ins, backing up what it replaces. Hand-made
  `20auto-upgrades`/`52upkeep` files can be adopted in one step (converted
  to a policy shown first, backed up, removed; `docker-update.sh` adoption
  lands with container stacks. Design: `docs/PATCHING.md`.
- **Patching completes the lifecycle (phases 3–6).** Remote managed hosts:
  enrol by VPN IP with SSH fingerprint confirmation, an app-owned key locked
  to the versioned `opsdesk-remote` script (SHA-256 re-checked before every
  use), Join-the-VPN for hosts that are not peers yet, and parallel status
  collection for every host. Container stacks: registry digest checks
  (cached 6 h, no pulling), protected stacks shown locked — Nextcloud AIO
  detected by its mastercontainer and never touched — per-stack update with
  recreate-only-on-digest-change, and adoption of `docker-update.sh` into the
  app-owned `opsdesk-stack-update.timer`. Reboots: typed-name immediate
  reboot and window-scheduled reboots, watched until the host answers again
  (15-minute alert otherwise), with pre/post failed-unit and container-health
  regression checks on OS runs. Alerts and Overview "Needs attention" gain
  the patching findings (failed runs, stale security/reboot, host down after
  reboot, stack failures, regressions) through the existing destinations.
- **Patching: discover hosts, onboard with a key.** The Patching landing
  page now feeds off the client list: "Check VPN clients for SSH hosts"
  probes each client's VPN IP (on demand only) and lists SSH responders —
  likely Linux hosts — with an Onboard button into enrolment. The add-host
  page is a numbered 3-step flow (check fingerprint → install → confirm)
  with copyable commands, and enrolment can install `opsdesk-remote` itself
  using an SSH key: one sought on this server, or one pasted in (stored
  root-only, used once, deleted). Stack updates now confirm first, reboots
  use a sheet naming what goes down, re-pinning an updated `opsdesk-remote`
  is a button, per-stack mode overrides live in the policy editor, and the
  Alerts page gained toggles for the patching events.
- **AdGuard Home health no longer advises on rate limiting.** The "peaked at N
  queries/s (rate limit …)" and "VPN subnet not in the rate-limit allowlist"
  findings are gone, along with the helper's ratelimit parsing: whatever limit
  is set in AdGuard Home is the admin's choice. Plain-DNS upstream and short
  rewrite TTL findings remain.

## 3.0.1 (2026-12-13)

- **Fix: nightly log rotation failed** (`logrotate.service` in the failed state). The rule
  still ran as the old `opsdesk-vpn` user, which cannot read the root-only log folder since
  the app runs as root. It now rotates as root, and setup takes over a log file left owned
  by the old user.

## 3.0.0 (2026-12-13)

A line under the 2.x series: one coherent, lighter app, with everything from 2.16-2.17.2
plus a final pass. Upgrading from any 2.x keeps every setting and client.

**What OpsDesk VPN is now:** a web app for a WireGuard server: Overview (what needs
attention, setup checklist, live tiles, network map with light traffic flow, device table
with DNS status), Clients, Network (LAN access, client-to-client, diagnostics), DNS
(AdGuard Home connection and health, internal zone, client DNS), Activity, Alerts,
Updates (Gitea and local releases, automatic rollback) and Server (status, Let's Encrypt
certificate, backup and restore).

Since 2.15:
- **Removed:** the 3D map and heavy animation (three.js, GSAP, d3), and the eBPF traffic
  map with its service, flow history and per-client destinations. Upgrades clean up all of
  it, including the old database tables.
- **Kept, lighter:** the 2D network map with CSS traffic dots, live line widths and hover
  highlight; about 10 MB of script memory on the Overview.
- **CI:** one job per push on the single runner next to Gitea: check, build, release in
  under two minutes.

Final pass (this release):
- Page buttons hug their label on desktop everywhere (some stretched full width); still
  full width on phones and in sheets.
- DNS page: one "Test connection" for AdGuard Home instead of two near-identical ones.
- Client page: DNS servers are shown once (the DNS section), not again under Routing.
- Dead code and styles left by the removals are gone; the docs describe the app as it is.

## 2.17.2 (2026-12-13)

- **Network map traffic is back, the light way.** Dots run along each online device's line,
  faster with more traffic; lines get thicker with live throughput; hovering or focusing a
  device highlights its line and dims the rest. Plain CSS animation driven by the live
  stream: no WebGL, no animation loop, about 10 MB of script memory. Off under reduced motion.

## 2.17.1 (2026-12-13)

- **Faster, simpler CI.** One job per push to `main` on the single runner (uk, next to
  Gitea): check (lint, format, types, tests in parallel, lock, shellcheck), build, release.
  No separate jobs, no lintian or install/upgrade test runs (those three built extra
  packages and installed a compiler toolchain every time; run them by hand when packaging
  changes), and nothing to install in the job: it uses the runner's own image, with the uv
  and download caches kept between runs.
- **Fix:** 2.17.0's package build failed (a leftover line for the removed flows service),
  so 2.17.0 was never released; this release carries all of 2.16.0 and 2.17.0.

## 2.17.0 (2026-12-13)

The traffic map ("who talks to what", the eBPF flow counter) is removed. The app is about
the VPN itself: devices, the network map, DNS, alerts, updates, backups.

- **Removed:** the eBPF program and its loader service, the conntrack fallback, the
  Network page's Traffic map section (on/off, LAN names, flow history and its delete),
  the client page's "Where this client's traffic goes", per-host pages, the backup's
  "Include traffic-map history" option, and the related attention items and checklist step.
- **Cleaned up on upgrade:** `opsdesk-vpn-flows.service` is stopped and removed, its TC
  filters on the WireGuard interface are detached, and its state, spool and sysctl drop-in
  are deleted; the old flow tables are dropped from `history.db`. The package no longer
  needs `libbpf1`.
- **Kept:** the AdGuard Home connection (now its own setting on the DNS page), which the
  DNS column, AdGuard health and the internal DNS zone use. Backups made before 2.17 still
  restore (any flow history in them is skipped).

## 2.16.0 (2026-12-13)

Plain and light again: the heavy animation is gone. A browser tab on the Overview now uses
about 10 MB of script memory, with no WebGL and no animation loop.

- **Removed:** the 3D network map and its 2D/3D switch, the Overview intro, moving traffic
  dots, sparks and link effects, counting numbers, the glowing background, the toast countdown
  bar, swipe and burst, dialogs growing from the click point, the name flying into the client
  sheet. The vendored three.js, GSAP and d3 libraries are gone with them (idiomorph stays: it
  keeps the live refresh from flickering).
- **Kept:** the 2D network map, live rates (calm, Mbps), light hover and page transitions,
  sheets and toasts.

## 2.15.0 (2026-12-13)

Failures are now visible in the journal (`journalctl -u opsdesk-vpn`) instead of being
silently absorbed. Pages still degrade exactly as before rather than erroring.

- **One logging setup** for the web app, the history collector and the root helper: stderr
  (journald), `time LEVEL logger [request-id] message`. Level: `OPSDESK_VPN_LOG_LEVEL`
  (default `WARNING`), separate from the action log.
- **Request ids.** Every request gets one; it is on each log line of that request and in the
  `X-Request-Id` header.
- **Unexpected errors** are logged with a full traceback and answered with a generic
  "Internal server error" plus the request id. The response never contains the exception
  text. Helper failures (502) and HTTP errors are unchanged.
- **Helper boundary.** A bug inside the helper is logged with its traceback and reported as
  "helper failed while running <command>"; expected refusals keep their message.
- **Live stream.** A WireGuard read failure is logged once when it starts and once when it
  recovers, not every second.
- **Silent fallbacks now say why.** About 20 places where a page or the collector quietly used
  a fallback now log one line, at most once a minute per kind.
- **Recovers faster.** A failed fetch of cached server or network state is retried after 5
  seconds instead of being remembered as empty for a minute.
- **Corrupt state files** (client metadata, insights, flow state) are reported once per file; a
  missing file stays silent.
- **`collect-history`** exits 1 with a logged traceback on failure; on success stdout is still
  exactly one JSON line.

## 2.14.4 (2026-12-13)

Layout fixes from a page-by-page review (desktop and phone, dark theme):

- Section titles further down a page (Devices, Traffic, and most client-page sections) were
  invisible until scrolled into view, and hid again after scrolling back up: a scroll-linked
  fade-in. Headings no longer animate.
- Overview: the status dot next to "Online" in the device table was squashed into a thin bar.
- Phones: stacked tables split values across the row ("0.1 Mbps" in the middle,
  "/ 0.4 Mbps" at the edge). Each value now stays together on the right, in every table.
- Client: the switch row read "Enabled / Enabled"; it now says whether the device can connect.
  The DNS card's row is titled "DNS" instead of repeating its own "via AdGuard" badge.
- Network: the Diagnostics "Test" button overhung its row.
- DNS: the read-only legacy DNS settings card duplicated the form below it and is gone (its
  explanation moved under the form). The note at the bottom of the AdGuard health card no
  longer touches the card edge. Paragraph text inside cards matches the rest of the page.
- Activity: the client and type filters are proper cards, level with the Filter button.
- Alerts: "Save alert settings" and "Send test alert" sit side by side; labels such as
  "Cooldown (seconds)" no longer wrap.
- Updates: releases older than the running version are offered as "Roll back to …" instead
  of "Install …"; the intro note no longer touches the card edge.
- Server: the LAN address row is the address plus a "LAN only" badge (the long sentence moved
  into its tooltip).

## 2.14.3 (2026-12-13)

- Live rates are shown in **Mbps** (one decimal; "0 Mbps" for next to nothing) on the tiles,
  the device table, the map and the client sheet. Daily totals stay in MiB/GiB.
- The device table keeps a **stable order**: online devices first, then by name. Rows no longer
  reshuffle every time traffic changes.
- Fixed: a device that went offline while the Overview was open lost its link line instead of
  showing it dashed. The "disconnect" animation left its last frame stuck on the line.
- CI: the runner now takes up to 5 jobs at once; releases still run one at a time, oldest first.

## 2.14.2 (2026-12-13)

- 3D map: hovering a device no longer flickers. The camera no longer leans toward the
  hovered device, because that slid it out from under the pointer and toggled the hover on and
  off. Devices now have a larger, steady hover target with a short grace period, and the
  highlight eases in.
- 3D map: the rings are nearly flat now (a calm disc instead of a tilted sphere), with the
  camera a little higher.

## 2.14.1 (2026-12-13)

- Calmer live numbers. Rates on the Overview (tiles, device table, map labels) no longer count
  up and down every second. A shown rate now changes at most every 3 seconds, and only when it
  really moved (about 15% or more, or to or from zero), with a short fade. The moving dots and
  line widths still follow the live rate smoothly.

## 2.14.0 (2026-12-13)

- **Sheets and dialogs open from what you tapped.** They grow from the button, row or map node
  that opened them. Opening a device from the table, the 2D map or a 3D label makes its name
  fly into the client sheet's title.
- **Toasts** show a thin countdown bar (it pauses while you hover), can be swiped away (a flick
  is enough), and the rest of the stack closes the gap smoothly. Success messages get a check
  that draws itself.
- **"Saved ✓"** on auto-saving settings draws its check.
- **A real new certificate** is celebrated with a small burst on its message. Nothing else
  triggers it.
- **Invalid form fields** shake once (a brief tint under "reduce motion").
- **Ambient glow:** on the Overview the page background glows faintly with total live
  throughput, brighter when the VPN is busy. Cards stay solid, so text contrast is unchanged.

## 2.13.0 (2026-12-13)

- **3D network map** (Overview → Network map → 3D, remembered per browser). The server is a
  glowing core; devices orbit it on tilted rings. Every online device's link carries two
  particle streams, download flowing out and upload flowing in, each as dense and as fast as
  its real rate; the core breathes with total throughput. A new handshake sends a flare down
  the link. Hover a device (or its label) and the camera leans toward it; click to open it.
  Offline devices sit dim on a dashed link; disabled ones are left out.
- The 3D switch only appears where it runs well: WebGL 2, a device with more than 4 cores and
  4 GB, and "reduce motion" off. The 2D map stays the default and the fallback, and phones keep
  the 2D map.
- Fixes the 2.11.0 and 2.12.0 package builds: the vendored-library check printed its result
  where CI expects only the package path.

## 2.12.0 (2026-12-13)

- **The Overview is alive.** Live refreshes now morph into the page instead of replacing it,
  so only what changed moves: device rows slide to their new order, the online count counts,
  and a device that comes online gets its link drawn out to it while one that drops off
  "disconnects" (the link snaps back, the node shivers).
- **Traffic you can see.** The dots on each link move at a speed set by that device's live
  rate (from the push stream, every second) and speed up or slow down smoothly; link widths
  glide to the current throughput; every new WireGuard handshake sends a spark from the
  server down that device's link. Hover or focus a device to light its link and dim the rest.
- **Opening the Overview.** The server card appears, links draw out to each device (online
  ones first) and the tiles count up. The longer version plays on your first visit of the
  day; any key, click or scroll skips it.
- With "reduce motion" on: no intro, no moving dots or sparks; numbers change at once.
- Bundles idiomorph 0.8.0 (0BSD, checksum-pinned) for the in-place page updates.

## 2.11.0 (2026-12-13)

- Groundwork for the upcoming animations: the animation and 3D libraries (GSAP, Three.js, d3-force) are
  now bundled with the app, checksum-verified at build time, and served by the app itself (no outside
  requests). They load only on the pages that use them, so nothing changes yet and pages are no heavier.

## 2.10.1 (2026-12-13)

- The running version is shown at the bottom left of the sidebar and, on phones and
  tablets, in the account menu.

## 2.10.0 (2026-12-13)

- **DNS bypass detection.** The root helper gains a read-only `dns-bypass-status`
  command: it streams AdGuard Home's query log (last hour, garbage-tolerant, missing
  log is an empty result) and reports per VPN address the query count, last query,
  upstreams and peak queries/second, alongside each client config's `DNS =` line and
  the server's DNS. The Overview device table and the client page now have a
  **DNS** state: `via AdGuard` (queried in the last hour), `bypassing` (online but no
  queries) or `—`. When client configs use a different DNS than the server, the
  attention feed offers a one-click fix that backs every changed config (both copies)
  up to `/var/lib/opsdesk-vpn/backups/`, rewrites only the `DNS =` line atomically
  (owner and mode kept) and marks those devices "re-import needed" until they appear
  in the query log. This finds the clients that silently skip the server's AdGuard
  Home (public DNS in their profile, or a profile that never got updated).
- **One canonical app address.** A new setting (`OPSDESK_VPN_CANONICAL_URL`, or
  derived as `https://<server>.<zone>:<port>` when a certificate for the zone is
  installed and the name resolves) is now the address everything points at: the
  Server page shows it (the LAN IP is labelled "LAN only"), the setup checklist
  tracks it, and the installer prints it. Visits by bare IP get a 308 redirect to
  the canonical host, keeping path and query — `/api/health` exempt, and no
  redirect at all when there is no valid certificate. This avoids the trap where
  `https://192.168.0.131:8090` is swallowed by a same-subnet route on remote
  networks and then denied by WireGuard's kill switch; the hostname works
  everywhere and carries a valid certificate.
- **The server's own DNS through AdGuard.** The Server page now checks whether
  this host itself resolves via AdGuard Home (loopback nameserver in
  `/etc/resolv.conf` plus AdGuard actually answering there) and warns when it
  does not — on homeserver the server used public plain-DNS resolvers, so its own
  lookups skipped AdGuard entirely. An opt-in button switches it to
  `nameserver 127.0.0.1`, but only after AdGuard answers a test lookup, with a
  backup in `/var/lib/opsdesk-vpn/backups/` and the old servers kept as commented
  fallbacks; if the post-switch lookup fails the change is rolled back
  automatically. A symlinked (systemd-resolved-managed) `resolv.conf` is refused
  rather than fought. AdGuard Home's own configuration is never touched.
- **Safe in-app upgrades from local releases.** The Updates page can now install a
  release already present in `/srv/opsdesk-vpn-releases` (where CI copies each
  `.deb`), following the same guarded steps as a manual deploy: verify the package
  against `SHA256SUMS`, refuse if an `apt-get -s` dry run would install or remove
  anything but opsdesk-vpn, take a `preupgrade-<timestamp>.tar.gz` backup of the
  configuration/state paths into `/var/lib/opsdesk-vpn/backups/` (newest 5 kept)
  with a rollback script beside it, install with apt, and require the app to be
  healthy within 60 seconds — otherwise the previous release is reinstalled and
  the backup restored automatically. Progress and every step are shown on the
  Updates page, as with the existing online updater.
- **Network map on phones.** Below 640 px the map now renders a vertical layout
  from a new pure `layout_phone()` in `opsdesk/netmap.py`: the server card on top,
  the internet and LAN as chips under it, then one row per device (state dot, name,
  IP, link state, current rate) down a spine. The legend semantics are unchanged —
  solid = online, moving dots = traffic, dashed = offline, dotted = never
  connected, no line = disabled — and the moving dots still stop under
  `prefers-reduced-motion`. At 420 px the map is now readable instead of a
  shrunken desktop arc; desktop widths keep the existing map.
- **AdGuard Home health (advice only).** The DNS page gains an "AdGuard Home
  health" card built from a new read-only helper command (`adguard-health`):
  it parses `AdGuardHome.yaml` (rate limit and allowlist, upstream/fallback
  lists), measures each client's peak queries/second from the query log, and
  lists rewrite TTLs. Findings cover rate-limit pressure (a client at or above
  the configured limit), plain-DNS upstreams or fallbacks, very short rewrite
  TTLs, and the VPN subnet missing from the rate-limit allowlist — each with a
  one-line explanation and the exact AdGuard setting to change. Nothing is
  written: OpsDesk VPN never manages AdGuard Home itself.

## 2.9.0 (2026-12-13)

- Live updates by push. The Overview now opens one Server-Sent Events stream
  (`/api/stream`, same login as everything else) and the "Right now" tile and each device's
  "Now" cell update every second from real WireGuard counters; a device connecting,
  disconnecting or completing a handshake refreshes the page content straight away. One
  shared sampler reads WireGuard at most once a second while anyone is watching and sleeps
  when nobody is, however many tabs are open. If the stream is unavailable (or more than 12
  tabs are open) the page falls back by itself to refreshing every 5 s, and reconnects with
  growing waits. The stream closes while the tab is hidden. The web server now runs 32 threads
  (still one process) so open streams do not block other requests.

## 2.8.0 (2026-12-12)

- Motion foundation. New shared spring easings (snappy, gentle, bouncy) and duration roles
  (120 / 200 / 320 / 420 ms), plus a small motion toolkit used by later releases. On phones the
  active tab pill now slides between tabs when you navigate. The header compacts as you scroll
  and section titles fade up as they come into view (CSS scroll-driven animations; an
  IntersectionObserver fallback elsewhere). Details/disclosure panels animate their height.
  Everything respects "reduce motion". Modules load through an import map, which the
  Content-Security-Policy allows by exact hash (no `unsafe-inline`).

## 2.7.0 (2026-12-12)

- Clients open as a side sheet over the Clients list and Overview (desktop side
  sheet, phone bottom sheet) instead of navigating away: the shared client partial
  is fetched from `/client/<name>?embed=sheet`, parsed inertly, and its controls
  autosave in place — enable/disable, tunnel type, and (for split-tunnel clients
  while global LAN is on) LAN access via the new narrow
  `POST /client/<name>/lan-access`, which reads the globals fresh server-side.
  The sheet pushes `/client/<name>` (Back closes it and restores the URL) and
  refreshes state and traffic every 5 s from `/api/client/<name>`, whose cache is
  cleared by every client change. Without JavaScript, client links still load the
  full client page. Traffic direction is the device's everywhere now (↑ sent =
  WireGuard rx, ↓ received = tx), fixing the Clients-list arrows and the client
  sparkline/table labels.

## 2.6.3 (2026-12-12)

- Network map tidied. The LAN and client-to-client policy lines moved inside the LAN and
  server boxes instead of floating over the links; the legend is its own row with swatches
  drawn exactly like the map's lines. Online node labels lost a stray green outline (the
  link style leaked onto them). Traffic is shown as moving dots over a solid line, so a busy
  device no longer looks like an offline one (dashed). "Never connected" is dotted, distinct
  from offline; disabled devices have no line.

## 2.6.2 (2026-12-12)

- The Certificate tab no longer shows a stale renewal failure once a newer certificate is
  installed. A failure recorded before the installed certificate was written is shown as
  history ("certificate issued; an earlier attempt failed at …") instead of a red error.
  This cleans up hosts where 2.6.0 issued the certificate but the restart cut off the
  success record.

## 2.6.1 (2026-12-12)

- Certificate renewal records its result before restarting the app, and only queues the
  restart (`systemctl restart --no-block`). Before, the helper (which runs inside the app)
  waited up to 30 s for the app's own restart; a slower stop crashed it after the new
  certificate was installed but before the success was recorded, so the Certificate tab
  kept showing the previous failure.
- The app restarts only when the certificate actually changed. A renewal that is not due
  yet (the twice-daily timer, most days) records "ok (not due)" and leaves the app running.

## 2.6.0 (2026-12-12)

- Let's Encrypt via Cloudflare works again. Renewal failed with `unrecognized DNS provider:
  cloudflare` because Debian's lego 4.9.1 is built without the Cloudflare provider (its help lists it,
  but the code is not in the binary). The package now bundles the upstream lego 4.35.2 (pinned, SHA-256
  checked at build) and no longer depends on the system lego or certbot.
- Production certificates only: the "Use staging certificates" switch, the staging option in the
  helper and the certbot fallback are removed. An existing `staging=` line in `cert.conf` is ignored.

## 2.5.0 (2026-12-12)

- Network page Access card autosaves (the new `data-autosave`): both switches, the LAN
  subnet (on Enter or leaving the field) and the client tickboxes save on change, with
  "Saved ✓", Undo, and the old value back if the save fails. No Apply button any more
  (a Save button shows only without JavaScript).
- Split-client tickboxes now mean "this client has LAN access": ticking adds the LAN
  subnet to that client's tunnel, unticking removes it (helper `net-apply clients=exact`;
  other callers keep the add-only behaviour).

- Shared UI pieces: one `ui.sheet` macro (all existing dialogs moved onto it, with swipe-down,
  focus return, scroll lock and a busy spinner), toasts with Undo (server flashes become toasts),
  `data-autosave` save-on-change with a JSON `saved()` helper, motion tokens and cross-page view
  transitions. Demos on `/dev/components`. No page redesigned.

## 2.4.1 (2026-12-12)

- Network page: "Reach my local network" and "Let VPN clients talk to each other"
  now save as soon as they are flipped, like the page's other switches. Before, they
  only changed in the browser until "Apply network settings" was pressed further
  down, so a switch could show on while the server still had it off. A failed save
  puts the switch back. The button is now "Apply subnet and clients".

## 2.4.0 (2026-12-12)

- Server page reorganised into three sub-tabs (segmented control, one URL per tab:
  Status `/server`, Certificate `/server/certificate` or `?tab=certificate`, Backup
  `?tab=backup` — `/server/backup` stays the download endpoint). Each tab loads only
  its own data. Status: one header card (up/down, port, uptime, handshake), peers,
  real traffic totals since the interface came up, the last WireGuard start labelled
  as such, and restart behind a confirmation sheet. Certificate: type badge
  (self-signed / Let's Encrypt / staging / expiring soon), Cloudflare settings in
  token → email → staging → Save order with instructions behind a disclosure, Renew
  below it and disabled until a token is saved. Backup: short private-keys warning,
  styled file picker, automatic backups as date/size rows. Endpoints, form fields
  and every confirmation/check are unchanged; the zone summary moved to the DNS page.
  The Overview's certificate findings and checklist step open the Certificate tab.
- **Overview: "Needs attention" and a setup checklist.** A card above the tiles lists
  what needs doing, most severe first: WireGuard down, the traffic-map service
  failed, a certificate expiring (< 21 days; critical < 7) or self-signed, no backup in
  30 days, a client not seen for 30+ days, an update available, a hand-made
  client-to-client rule to adopt, and a traffic map without AdGuard Home. Each row has
  one action; informational ones can be dismissed and return when their state changes.
  Below it, a six-step setup checklist (client, LAN access on, real certificate,
  backup, alerts, traffic map) hides itself for good once complete. Both refresh with
  the rest of the page; `GET /api/insights` returns the same data as JSON.
- New `insights.json` in the state dir: last backup download, dismissals, and the
  checklist-done flag. `/server/backup` records a successful download there.
- Not covered yet: failed `firewall`, `history` and `cert-renew` units (the helper
  does not report them), and the checklist's LAN step counts only "LAN access on".

## 2.2.0 (2026-12-12)

- Network page redesigned: status chips (LAN, client-to-client, traffic map mode,
  internet naming), then Access (one Apply; adopting a hand-made wg0.conf rule
  inline), Diagnostics on one row with an inline result, Traffic map (auto-saving
  switches, editable LAN names), and Data & privacy (retention behind Details,
  delete behind a confirmation sheet). Long explanations moved into "Learn more".
- DNS page: an "AdGuard Home (query log & naming)" card replaces the credentials form
  on the Network page (same endpoints, fields and root-only `adguard.conf`); old
  `/network#adguard` links land there.
- Client-to-client has one effective state: on when the app's chain or a hand-made
  wg0.conf rule allows it, everywhere it is shown (helper, chips, toggle, Overview map).
- Toolchain: the eBPF object is built with clang 21 (trixie-backports, was clang 19);
  libbpf 1.5.0, CPython 3.15.3 (python-build-standalone 20261211), Flask 3.1.3,
  gunicorn 27.0.1, argon2-cffi 25.1.0, pytest 9.2.0, ruff 0.17.7, mypy 2.4.1, uv 0.13.15,
  actions/checkout v7, setup-uv v10.4.2: all the latest releases.

## 2.1.0 (2026-12-12)

- New Overview. Tiles: devices online (and which are not), live download/upload,
  today's traffic (busiest device, yesterday), tunnel state and uptime.
- Network map: the server in the middle, the internet and its LAN on the left (with
  whether VPN clients may reach the LAN), every VPN device on the right. Link style
  shows online / offline / never connected / disabled; line width and motion follow
  the device's current traffic. Click a device for its page.
- Device table: status (or when it was last seen, kept across WireGuard restarts),
  the address it connects from, rate now, today, and a 24-hour sparkline.
- Live rates come from consecutive snapshots (the page refreshes every 5 s), falling
  back to the one-minute history samples.
- Removed from the Overview: the "who talks to what" Sankey (still on each client's
  page and per LAN host), the 30-day chart, "Most traffic this week", "Recent
  handshakes" and the since-interface-up totals. A 24-hour traffic chart replaces them.

## 2.0.0 (2026-12-12)

- The web app now runs as root and calls the helper in-process: no sudo rule, no
  `opsdesk-vpn` service user. Upgrades remove the old sudoers file.
- New `opsdesk` package: config, ports (Protocols), adapters, and Flask-free
  services (status cache, auth, rate limiter, action log). `history.py`, `alerts.py`
  and `flows.py` moved into it.
- `app.py` split into an app factory (`create_app`), a service container and one
  blueprint per feature.
- Update checks, client tunnel metadata and the traffic-map collector moved out of
  the blueprints into Flask-free services (`UpdateService`, `ClientMeta`,
  `FlowCollector`, `FlowSettings`), injected through the container.
- Self-update: a `die()` during install now rolls back and always writes a terminal
  status (never stuck "running"); the rollback verifies the installed version with
  dpkg; the cache is pruned after failures too, so a failed version never displaces
  the known-good copy.
- Helper errors: timeouts, OS errors and import-time failures now surface as
  `HelperError` (audit-logged) instead of a bare 500. The per-call `timeout` is
  advisory: the helper bounds each external command itself.
- Fixed: lego was given the Cloudflare token file via `_FILE`, which it reads
  verbatim; the token is now passed directly. `cf_verify` tolerates a non-object reply.
- Static files are cached under a version stamp (pages and data stay `no-store`).
- The Server page runs its four helper calls side by side.
- The traffic map is on by default, and stays off if an admin turned it off on the
  Network tab (helper `flows-default-on`, `flows-disable by=user`).
- Every push to `main` that passes CI is released: the version comes from the newest
  release tag (patch + 1) unless `pyproject.toml` is raised above it, and the release
  creates the tag (`packaging/next-version.py`). The upgrade test starts from the
  newest release.
- arm64 packages are no longer built or published (amd64 only); old arm64 releases
  are still pruned by `publish.py`.
- The test suite was cut to the essentials.

## 1.8.0 (2026-12-12)

One release with everything since 1.4.0: in-app updates (1.5), the eBPF traffic
map (1.6) and the internal DNS zone with AdGuard readiness and wildcard
certificate renewal (1.7). 1.5, 1.6 and 1.7 were never released separately.

- **One AdGuard Home credentials file**: the traffic map now reads and writes
  `/etc/opsdesk-vpn/adguard.conf` (`url=`, `username=`, `password=`, plus
  `dns=` for PTR lookups), the same root-only file the internal DNS zone uses.
  Saving it on the Network tab makes it available to both.
- **Cloudflare API token on the Server page**: paste the token (Edit zone DNS)
  and the Let's Encrypt email under *TLS certificate*. The token goes to the root
  helper on stdin only, is stored root-only in `/etc/opsdesk-vpn/cloudflare.token`,
  is checked against Cloudflare's token-verify endpoint, and is never shown
  again; *Check token* re-verifies it, *Remove the saved token* deletes it. The
  renewal timer skips cleanly until a token exists. Purge removes both files.
- Fixes found while merging: the CI upgrade test installs `python3` for its fake
  release feed and health server (the 1.5 deb job failed on it); lint fixes in
  the 1.7 tests; adding a client may now read `zone-status`.
- An unwritable action log (full disk, bad permissions) no longer turns a completed
  action into a 500; the line goes to stderr (journald) instead.
- Test: the `opsdesk-vpn.sudoers` comment must list every helper subcommand.

## 1.7.0 (2026-12-12)

- **Internal DNS zone** (`int.demo.example`, constant) served by AdGuard Home on the
  server, managed through AdGuard's HTTP API (`/control/rewrite/*`). The feature is
  gated: the DNS page shows an Internal DNS section that reports AdGuard Home readiness
  (installed, running, answering DNS on the VPN address, port 53 owner, API reachable,
  credentials present and valid) and keeps the zone switch disabled until ready. If
  AdGuard Home is not installed, the page shows the install command
  (`sudo opsdesk-vpn-setup --install-adguard`) with a copy button.
- **Automatic records**: `homeserver.<zone>` and `opsdesk.<zone>` -> server VPN address,
  and `<client>.<zone>` -> each client's VPN IP (AAAA too when IPv6 is on).
  Records are reconciled when the DNS page opens and can be reconciled on demand; only
  rewrites owned by OpsDesk VPN (tracked in `/var/lib/opsdesk-vpn/dns-zone.json`) are
  created or deleted.
- **Manual records**: A/AAAA (private) or CNAME inside the zone, added/removed from the
  DNS page. Names that collide with automatic/client records are refused.
- **Client DNS apply action**: one DNS-page action sets the server's `DNS1` to the server
  VPN address and rewrites selected client configs to `DNS = <vpn_ip>, int.demo.example`
  (search domain for short names). Split-tunnel clients are opt-in per client with a
  warning. Devices must re-import/re-scan profiles.
- **Trusted wildcard certificate**: Let's Encrypt DNS-01 via Cloudflare (token in
  `/etc/opsdesk-vpn/cloudflare.token`, root-only, passed via environment file/variable,
  never on a command line). `cert-status`/`cert-renew` helper commands, a systemd
  service+timer (`opsdesk-vpn-cert-renew.timer`, twice daily), and a Server-page renew
  button. The issued cert is installed as OpsDesk VPN's TLS cert (key 0600) and the app
  is restarted; with no token/cert the self-signed cert remains the fallback. Optional
  best-effort AdGuard TLS toggle (off by default).
- **Setup/packaging**: `opsdesk-vpn-setup --install-adguard` (interactive, refuses
  inside dpkg/no-tty, checks port 53 first, downloads official installer over HTTPS,
  asks for confirmation). Setup creates `/etc/opsdesk-vpn` (0755 root) and never writes
  credentials. `lego`/certbot DNS-01 packages recommended; postrm removes the cert-renew
  timer/unit.
- **Tests**: AdGuard readiness states, zone subcommand gating, record generation/validation,
  reconcile diff against a fake AdGuard API, credential file parsing/refusal, DNS rewrite
  with search domain, cert status parsing, renew argv without token, fake backend with
  fake AdGuard.

## 1.6.0 (2026-12-12)

- **Traffic map ("who talks to what")**: a small eBPF program (CO-RE C, TC
  clsact on the WireGuard interface, ingress and egress) counts packets and
  bytes per (client VPN address, remote address, protocol, server-side port,
  direction). It reads only the IPv4 header and the TCP/UDP port numbers,
  never payloads, never drops or changes a packet (always `TC_ACT_OK`), and
  collapses ephemeral ports (≥ 32768) so a client talking to SMB is one row.
  Per-CPU hash maps of 16384 entries, double-buffered; when full, bytes go to
  a per-client "other" bucket. Measured cost: ~49 ns per packet (ingress),
  ~45 ns (egress) on kernel 7.0 with `BPF_PROG_TEST_RUN`; 5.3 MiB of locked
  kernel memory on 4 CPUs.
- **`opsdesk-vpn-flows.service`** (root, C + libbpf, shipped disabled): loads
  the program, re-attaches by itself when `wg-quick` restarts, and every
  minute drains the idle buffer into a root-only spool file
  (`/var/lib/opsdesk-vpn-flows/spool`, kept ≤ 1440 files). Turning the map off
  detaches the program and stops the service.
- **Fallback**: without eBPF (no BTF/TC/libbpf, or the loader fails), the
  helper uses conntrack byte accounting (`nf_conntrack_acct`, turned on and
  off again as needed); without either the map switches off cleanly and says
  why. The Network tab and the map show the mode.
- **Names**: VPN clients by name; LAN hosts from an editable "LAN names" list
  (Network tab) or reverse lookup through AdGuard Home; internet destinations
  from AdGuard Home's query log (same client, an answer holding that address,
  within its TTL; long-lived connections keep their name), shown as the site
  (e.g. `netflix.com`). The AdGuard Home URL/user/password live root-only in
  `/etc/opsdesk-vpn/adguard.conf`; only the helper talks to it; unreachable
  means bare IPs. Well-known ports get service names (SMB, HTTPS, QUIC, DNS…).
- **Storage**: flow tables in `history.db`: per minute for 24 h, per hour for
  30 days, per day for 1 year, pruned automatically; per client at most
  40/100/200 destinations per minute/hour/day, the rest summed into "other".
- **Views**: Overview gains a live map (clients → destinations, inline SVG,
  refreshed every 15 s; glyph shapes and labels, never colour alone; a ranked
  list on phones and a table equivalent); the client page shows "Where this
  client's traffic goes" for 1 h/24 h/7 d grouped as internet/LAN/other VPN
  clients/this server; each LAN host has a page ("SMB to NAS: phone 2.1 GiB,
  laptop 300 MiB"); optional "New LAN host" Activity event.
- **Privacy**: the Network tab says exactly what is recorded and for how long;
  "Clear flow history" deletes all of it. Backups leave flow history out
  unless "Include traffic-map history" is ticked.
- Root helper: new `flows-*` subcommands (validated input, own lock, AdGuard
  password only on stdin). Package: `libbpf1` dependency; `prerm`/`postrm`
  turn the map off, detach and remove its state.
- CI builds the eBPF object (pinned clang-19, libbpf 1.5) and the loader for
  amd64 and arm64 in the deb job and runs the userspace harness; the
  privileged `BPF_PROG_TEST_RUN` test runs by hand (see ARCHITECTURE.md).

## 1.5.0 (2026-12-12)

- **Updates page**: check Gitea for newer releases (on demand and once a day
  from the history collector; drafts/pre-releases excluded unless ticked;
  proper version ordering), showing the installed/latest versions, publish
  date, this architecture's package size, and the notes for every version in
  between (release body, falling back to `CHANGELOG.md` in the release).
  Unreachable Gitea is reported plainly with the last result kept. The
  read-only repository token is stored 0600 and never shown again; it is sent
  only to the configured Gitea host (stripped on cross-host redirects).
- **One-click install**: the root helper downloads the architecture's `.deb`
  and `SHA256SUMS` into `/var/cache/opsdesk-vpn/`, verifies hash + package
  metadata (name/version/architecture), takes an automatic pre-update backup
  (1.3 machinery), caches the currently installed package for rollback, and
  installs via a transient `opsdesk-vpn-update` unit that writes progress to
  a status file the page polls (reconnecting through the app's own restart).
  After installing it health-checks the app version, WireGuard with all
  enabled peers, and the unchanged client list; on failure it reinstalls the
  previous package, restores the pre-update backup, re-checks, and reports
  “rolled back”. Manual rollback to a cached version takes the same path.
  Only one update runs at a time, and never while a restore is running.
- **History**: every run is recorded (date, from, to, updated/failed/rolled
  back, error) on the Updates page and as Activity events; a new
  “update available” alert fires once per new version.
- CI gains a real Debian 13 upgrade test: install the old package, upgrade
  through the helper's update path against a local fake release feed, force a
  health-check failure and verify rollback, then manual rollback.

## 1.4.0 (2026-12-12)

- **Activity history**: a collector (systemd timer, every 60 s, one
  `wg show dump` snapshot for all clients) stores per-client rx/tx, latest
  handshake and online state, plus interface up/down, in SQLite at
  `/var/lib/opsdesk-vpn/history.db` (`history.py`). Counter resets after a
  WireGuard restart/reboot are handled (a drop counts from zero, never
  negative). Retention is pruned automatically: raw samples 7 days, hourly
  roll-ups 90 days, daily roll-ups 2 years.
  - **Client page**: traffic chart (24 h / 7 d / 30 d, inline SVG with a table
    equivalent) and a 7-day connection timeline from handshake history.
  - **Overview**: total traffic per day for 30 days (chart + table) and the
    clients that used the most data this week.
  - **Activity page** (new nav item): events newest-first — client
    online/offline, tunnel up/down, server restarted, client
    added/removed/enabled/disabled — filterable by client and type.
- **Alerts page** (new nav item): webhook (POST JSON), ntfy (server + topic,
  optional token) and SMTP email (STARTTLS/TLS/none) destinations in any
  combination, stored in `/var/lib/opsdesk-vpn/alerts.json` (0600; secrets are
  never shown again in the UI). Events: tunnel down/up, a chosen client
  offline longer than N minutes / back online, low disk space for the state
  directory, and the configured DNS server stopping answering (reusing the DNS
  page's check). Per-event cooldown plus one "resolved" message on clearing;
  a Test button sends to every destination and the last delivery result is
  shown on the page. Delivery failures are logged/shown and never stop the
  collector (`alerts.py`).
- Packaging: the `.deb` ships `history.py`/`alerts.py` and the
  `opsdesk-vpn-history` service+timer (enabled on install, removed by
  `postrm`); upgrading from 1.2/1.3 keeps all state and creates the history
  database lazily on the first sample. The demo backend seeds believable
  history so the new pages render without a real server.

## 1.3.0 (2026-12-12)

- **Backup** (Server page): "Download backup" now gives
  `opsdesk-vpn-backup-<server>-<timestamp>.tar.gz` with `/etc/wireguard` (`wg0.conf`, keys,
  client profiles, `clients.txt`), the server settings, client copies in
  the install user's `~/configs`, the app's state (`network.json`, `clients.json`,
  `admin.json`) and `/etc/default/opsdesk-vpn`, plus a `manifest.json` (app version, server
  name, creation time, every file with its SHA-256, size and mode). The page says plainly
  that the file holds every private key and should be stored somewhere safe.
- **Restore** (Server page): upload a backup and see a preview before anything changes:
  server, date, app version, number of clients, clients that come back or disappear,
  changed server settings, whether the server key differs and which files change. The
  archive is checked first by the root helper: made by this app, manifest checksums and
  sizes match, only the expected paths (no `..`, absolute paths, symlinks, hard links,
  devices or FIFOs), size limits (32 MiB upload, 64 MiB unpacked). On confirm the current
  state is backed up automatically, the files are written atomically with the right owners
  and modes, WireGuard is restarted with the verified restart and the firewall chains are
  rebuilt; if anything fails, the automatic backup is put back and the page says what
  failed. Backups from 1.0–1.2 (no manifest) can be restored too (WireGuard and server
  files only).
- **Automatic pre-restore backups**: the last 5 are kept root-only (0600) in
  `/var/lib/opsdesk-vpn/backups/` and listed on the Server page with a restore button.
- Root helper: `backup` is replaced by `backup-create`, `backup-stage`, `backup-preview`,
  `backup-list`, `backup-restore` and `backup-discard` (arguments validated, writes under
  the helper lock, the archive read from stdin and never passed to a command). The sudoers
  comment lists them. Helper error messages shown in the UI can be up to 500 characters.
- The app reads its version from `pyproject.toml`; the smoke test also downloads a backup.

## 1.2.0 (2026-12-12)

- **Network tab** (sidebar and bottom tab bar): two options, applied through the
  root helper into the app's own `OPSDESK-FWD`/`OPSDESK-NAT` chains (desired state
  in `/var/lib/opsdesk-vpn/network.json`, re-applied by the new
  `opsdesk-vpn-firewall.service` after reboots and Docker/WireGuard restarts).
  - **LAN access**: wg0 -> LAN forwarding + MASQUERADE for the detected LAN subnet
    (editable, validated private CIDR); existing split-tunnel clients can be
    chosen for the LAN subnet in their `AllowedIPs` (both profile copies
    rewritten atomically; devices must re-import/re-scan). Includes a
    "test a LAN host" TCP check from the server (host must be inside the subnet).
  - **Client-to-client**: wg0 -> wg0 forwarding, with detection of the hand-made
    `DOCKER-USER` rule in `wg0.conf` and a one-click **adopt** (dated backup,
    only the PostUp/PostDown lines removed, `wg-quick strip` checked, rollback
    on failure). Uninstalling removes the chains, jumps and unit (`postrm`).
- **DNS page**: set the server's `DNS1`/`DNS2` (backup first,
  only those keys change), with a reachability check before saving — a minimal
  DNS query from the server (UDP, TCP fallback) showing the answer and time;
  saving a server that does not answer needs an explicit override. A DNS
  server set to the server's own VPN address is queried at that address.
  Existing full-tunnel clients whose `DNS =` differs from the current setting
  are listed for a one-click rewrite (both profile copies; split-tunnel
  clients have no DNS line and are left alone; devices must re-import/re-scan).
- **Overview page** (new default page, `/`): tunnel health from `wg show dump` (interface up
  or down, name, listen port, peers on the interface, latest handshake), client counts (total,
  online, disabled, never connected), total received/sent since the interface came up, and
  the five most recent handshakes. It refreshes every 10 s from `GET /api/overview`. The
  client list moved to **Clients** (`/clients`); the sidebar and bottom tab bar now show
  Overview, Clients and Server.
- **Tunnel type is remembered** (audit Bug #12): when a client is added, full or split is
  stored in the app's own state file `/var/lib/opsdesk-vpn/clients.json` (never in the server's
  files) and the client page reads it from there. Clients made before 1.2, or with the
  external CLI, are backfilled once by the old AllowedIPs comparison and marked "Guessed"; the
  client page has a control to correct the type (it changes the record only, not the
  profile). Removing a client removes its record.
- **IPv6** (audit Bug #5): when IPv6 is on, each client's IPv6 address (derived from
  `clients.txt` the same way) is shown on the client page and in the client list on
  wide screens, and is searchable; with IPv6 off it is not shown at all.
- **Fewer status checks** (audit Bug #9): a new helper subcommand `snapshot` returns the client
  list, `wg show dump` and the interface in one `sudo` call (was two per poll). The app shares
  the result between all open tabs for 4 s and drops it after any change; polling stops while
  a tab is hidden.
 - Demo backend: the fake server with IPv6 on by default (`fakesys.py seed --no-ipv6` for off); the
  seed already covers both tunnel types.

## 1.1.0 (2026-12-12)

- **Restart is verified**: after a WireGuard restart the helper polls until the
  interface is back, listening on its configured port, with every enabled peer
  loaded — and says exactly what is missing if not. The page no longer just
  claims "restarted".
- **Real server health**: the Server page and the header health pill report the
  live interface state, listening port, peer count (of enabled peers) and the
  latest handshake, instead of systemd's `active · exited`.
- **Release checksums**: every release ships a `SHA256SUMS` (release asset and
  release notes; also copied to `/srv/opsdesk-vpn-releases` and re-verified
  there). Verify a package before installing it as root — see
  `docs/RUNNER-CHECKSUMS.md` for the runner-host change this still needs.
- **Readable times and traffic**: one relative-time format everywhere, with the
  exact time on hover; traffic figures are labelled as cumulative since the
  interface came up.
- **Remove moved**: deleting a client is now on the client's own page, away
  from the enable switch; the typed-name confirmation is unchanged.

## 1.0.0 (2026-12-12)

At the time, the project was complete at this version; 1.1.0 above reopens it for the
enhancements branch. Remaining items in `docs/AUDIT.md` that are not struck through are
known limitations.

- **Login on by default**, on homeserver too: one admin account (argon2), secure session
  cookie, CSRF on every form, 5 failed attempts per IP per 5 minutes. `OPSDESK_VPN_AUTH=none`
  remains available but is not recommended.
- Polish: the login page is centred again (no phantom sidebar offset); the "Off" filter is now
  "Disabled", so it can't be confused with "Offline"; aborted page transitions no longer
  log console errors; the sudo rule's comment lists the right subcommands; docs updated.

## 0.4.0 (2026-12-12)

- **App shell**: one fluid container (max 1280 px) on every page; sidebar from 1024 px, bottom
  tab bar below; sticky header with the server name, WireGuard health pill, live indicator
  and account menu; breadcrumbs and one page title per page; skip link.
- **Python 3.15 only**: the `.deb` bundles CPython 3.15.3 (python-build-standalone, pinned
  and SHA-256 verified), so it no longer depends on the system `python3`. One package per
  architecture: amd64 and arm64.
- **Headscale removed**: no mesh software besides WireGuard. The Mesh page, its
  helper commands and installer are gone; the backup covers `/etc/wireguard` and the server settings.
- `GET /api/health` for the health pill; `OPSDESK_VPN_SERVER_NAME` overrides the name shown.

## 0.3.x (2026-12-11)

- **Design system**: colour tokens with WCAG AA contrast enforced by tests, shape-coded
  status, blue "enabled" switches distinct from the green "online" dot, base components.
- **Demo backend** for development and tests: the real root helper against a simulated
  VPN server (never on a real one; "Demo data" banner on every page).
- Renamed to **OpsDesk VPN**, packaged as a `.deb` built on the Gitea runner
  (newest 3 releases kept); an existing earlier install is migrated automatically.
- Optional no-login mode; releases without an apt-registry token.
