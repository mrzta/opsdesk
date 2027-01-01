# Your server, afterwards

Updates, what to do when something is lost or broken, backups, the settings, and a name for your server. "Step 1" and the other steps are those of [SETUP.md](SETUP.md).

## Day to day

The apps update themselves. For the rest, sign in to your server as in step 1:

| | |
|---|---|
| Update the server, about once a month | run the line from step 2 again, without a name: it knows yours. Without one it also shows the check code again. [What it does](#update) |
| No internet, and the app waits for your server | restart the server on your hosting company's website. If you can't wait, press Disconnect, but then you are not protected |
| Is it working? | the PC says **Protected**. Press **Protection**, then **Check for leaks** |
| New phone or PC | step 6 with a new code, or step 4 with the same three. Then remove the old one on the web page |
| Somebody forgot their password | on the web page, the three dots next to their name: **New password** |
| Another server, or another person on this device | Settings, **Sign out**, then sign in again |
| Forgot your own password for the web page | `docker exec -it opsdesk opsdesk-vpn-passwd` |
| Lost the two-factor codes, or a passkey | `docker exec opsdesk opsdesk-vpn-passwd --disable-2fa`, or `--remove-passkeys` |
| Turned the page off, or it only opens from inside the VPN | `docker exec opsdesk opsdesk-vpn-passwd --web-on` |
| Lost a phone | remove it on the web page, and make a new password for that person |
| An update did something wrong | the installer goes back by itself when the new version does not start. By hand: [go back to the version from before](#go-back-to-the-version-from-before) |
| Something else is wrong | [where to look](#something-is-wrong) |
| See what goes on | `docker logs -f opsdesk` |
| Change a setting | as root, edit `/opt/opsdesk/.env`, then `cd /opt/opsdesk && docker compose up -d` |
| Stop with it | first press Disconnect and uninstall the app on **every** device, or they wait for a server that is gone. Then delete the server on your hosting company's website |
| Remove it, but keep the server | <code>curl -fsSL https://raw.githubusercontent.com/mrzta/opsdesk-vpn/main/docker/uninstall.sh &#124; sudo sh</code>. It asks first, then removes the program, the admin account, every device and every key, also in the copies that updates made. Docker stays |
| Set it up and take it down again and again | the same line with `sudo OPSDESK_UNINSTALL=yes sh` at the end asks nothing. `OPSDESK_KEEP_DATA=1` before `sh` keeps the keys and the account, so the next install is the same VPN. With a name, put `OPSDESK_VPN_ACME=https://acme-staging-v02.api.letsencrypt.org/directory` in `.env` while you try: Let's Encrypt gives a name only a few real certificates a week |

## Update

The line of step 2 updates a server that is there already. In this order:

1. It gets the new version. When that does not work, nothing changes.
2. It saves the keys, the settings and the accounts in `/var/backups/opsdesk-before-update-<date>-from-<version>.tar.gz`, for root only. The last three stay.
   The history of the traffic is not in it. When the copy can't be made, mostly because the disk is full, nothing changes.
3. It starts the new version, and waits until that works. Devices are without the VPN for some seconds.
4. Does it not work within two minutes? Then the version from before runs again with its own settings, and **stays**: the last line of `/opt/opsdesk/.env` is then
   `OPSDESK_IMAGE=…  # by the installer`, so `docker compose pull` does not bring the new one back. The next time you run the line it tries the newest again.

Ctrl+C goes back too. When your connection to the server breaks off meanwhile, the update goes on: run the line again to see how it is.

### Go back to the version from before

For a version that starts, and does something wrong. As root on the server:

```sh
ls /var/backups/opsdesk-before-update-*      # the names say from which version
cd /opt/opsdesk
echo "OPSDESK_IMAGE=ghcr.io/mrzta/opsdesk:4.26.0" >> .env      # that version
docker compose up -d
```

Are the accounts or the settings wrong as well? Then put those of that day back too. Everything that was changed since is gone, also devices that were added:

```sh
docker compose stop
tar -C / -xzf /var/backups/opsdesk-before-update-20270101-093000-from-4.26.0.tar.gz      # your file
echo "OPSDESK_IMAGE=ghcr.io/mrzta/opsdesk:4.26.0" >> .env      # again: the file had the .env of that day
docker compose up -d
```

The server stays on that version for as long as the line is there, and gets no security updates. To update again, take the line out of `.env` and run the line of step 2.

## Back up and move

**With the web page:** press *Download* at the backup in Settings, and choose a password for the file. Keep it somewhere else than on this server. *Restore a backup here*, in the Settings of
this server or of a new one, puts it back. The accounts of Private Internet Access and of your mail are not in it: add them again, the first with the same place. The mail
addresses of people are encrypted in it, and only the same server can read them.

**With everything,** as root on the server. It stops for a moment, because a database that is in use can't be copied:

```sh
cd /opt/opsdesk && docker compose stop; (umask 077; tar -C / -czf "/root/opsdesk-$(date +%F).tar.gz" etc/wireguard etc/opsdesk-vpn opt/opsdesk var/lib/docker/volumes/opsdesk-state/_data); docker compose start
```

Then take that file to another place, like your PC: `scp root@<server>:/root/opsdesk-*.tar.gz .` Whoever has it has every key of your VPN, so keep it safe, and delete the one on the server.

**To put that back** on this server, also when Docker or its system was installed again:

```sh
[ ! -d /opt/opsdesk ] || (cd /opt/opsdesk && docker compose down)
docker volume create opsdesk-state
tar -C / -xzf /root/opsdesk-2027-01-01.tar.gz      # your file
```

Then run the line of step 2. To move to another server, take the file of the web page instead, with *Restore a backup here* on the new one. Switch the VPN of the old
server off first. Two servers with the same keys at the same time take the devices away from each other.

## Something is wrong

As root on the server, from the top:

| | |
|---|---|
| Does it run? | `docker ps -a -f name=opsdesk` says `healthy`. `Restarting` or `unhealthy`: see the next line. Nothing there: run the line of step 2 |
| What does it say? | `docker logs --tail 50 opsdesk`. Do you ask somebody for help with it? Then take out the link with `setup?token=`, if there is one |
| Is the disk full? | `df -h /var/lib/docker /opt`. What Docker has: `docker system df`. `docker image prune` removes old versions that nothing uses |
| Does the VPN get through? | `docker exec opsdesk wg show` has a `latest handshake` for each device that is connected. For none of them? Then UDP port 51820 is closed at your hosting company or in your router |
| Is a port taken? | `ss -lntup` shows which program has it. Give OpsDesk another one: `OPSDESK_VPN_PORT=8091` for the page, `VPN_PORT=51821` for the VPN, in `.env` |
| The certificate of your name | `docker exec opsdesk opsdesk domain` says what is missing |
| The page does not open | does `curl -k https://<HOST_IP of .env>:8090/` on the server answer? Then it is the firewall. Is the page closed to the internet? `docker exec opsdesk opsdesk-vpn-passwd --web-on` |
| It hangs | `docker restart opsdesk`. Docker starts a program again that ends, and not one that only stops answering |

The server's settings, the VPN and the accounts are in `/opt/opsdesk/.env`, `/etc/wireguard`, `/etc/opsdesk-vpn` and the volume `opsdesk-state`. None of them goes when a container is removed.

## Settings

All of them, with what they mean, are in [`docker/env.example`](../docker/env.example). The ones you may want:

- **Close the page to the internet:** `WEB_IP=127.0.0.1`. It then opens through the VPN only, and nobody new can sign in to the apps from outside, so
  connect your devices first. Open is fine too: your account needs a code from your phone.
- **A trusted certificate,** which passkeys need: give your server [a name](#a-name-for-your-server). Does another web server have port 443 on it? Then let that one be the reverse proxy in front, and set
  `OPSDESK_TRUSTED_PROXY` to its address and `OPSDESK_VPN_CANONICAL_URL` to the name in the browser. It must pass on `Host`, `X-Forwarded-For` and WebSocket upgrades, without buffering.
- **The server itself on the VPN address,** for SSH for example: use [`compose.host.yaml`](../compose.host.yaml) as `compose.yaml`. Devices then also stay
  connected during an update. Port 53 on the VPN address must be free.

## A server at home

Its address on the internet can change, and then devices lose the way to it. Do you have a domain at Cloudflare? Then
[cloudflare-ddns](../ddns/README.md) keeps a name of it pointing at your server: a small container of its own, beside OpsDesk. Use that name
where you would type the server's number. The record has to be *DNS only*: Cloudflare's proxy passes no VPN on.

## A name for your server

With a domain name, like `example.com`, your server gets a certificate from [Let's Encrypt](https://letsencrypt.org), free of charge, and renews it by itself. The web page and your invitations then open without a
warning, and passkeys work. Your apps and devices notice nothing. Without a name everything stays as it is.

1. At the company where you have the domain, add an **A record**: the name `vpn`, and as its value the address of your server. No proxy in between: at Cloudflare, *DNS only*.
2. Let **TCP 443** in from everywhere, beside the two of step 3. Is the server at home? Forward it in your router.
3. Run the line of step 2 again, with your name in it. After `| sudo` it goes in the same place, before `sh`:

```sh
curl -fsSL https://raw.githubusercontent.com/mrzta/opsdesk-vpn/main/docker/install.sh | OPSDESK_VPN_DOMAIN=vpn.example.com sh
```

*You see:* `OpsDesk is running: https://vpn.example.com/`. Take that address from now on, without a number at the end. The same is on the page under *Settings*, *Web interface*, which also makes the line for you.

- The name becomes public, because every certificate is in a public list. Whoever finds it there finds the sign-in page, or nothing when the page only opens from inside the VPN.
- *No certificate?* The installer and the page say what is wrong, mostly the record or the port. The server tries again by itself, and the old address goes on working meanwhile.
- With *Only from inside the VPN* on, your own page stays at `https://10.8.0.1:8090`, with the server's own certificate. The invitations have the name.
- A renewal that fails for weeks is in the mails about *This server*, if you have those on. The VPN does not depend on it.
- **A reverse proxy**, like nginx, Caddy, Traefik or Cloudflare, has its own page: [OpsDesk VPN behind a reverse proxy](REVERSE-PROXY.md). On the same server the installer sees it and puts the page
  behind it. The VPN never goes through a proxy.
- **Before it starts**, a first install looks whether the server is ready: WireGuard in its Linux, the two ports free, room on the disk. What is wrong is said at once, and nothing is started. With a
  name it also says where the name leads, and who has port 443.
- A first install asks for the name when you run it by hand and gave none.
- After a restart of the machine whoever starts first has port 443, and when that is another program OpsDesk does not start. Then run the line of step 2 again.
- To stop with it, run the line with nothing after `OPSDESK_VPN_DOMAIN=`. Sign in with your password then: a passkey belongs to the name. Devices that joined with an invitation to the name stay connected; when
  somebody signs in on one again, they type the server's address.
