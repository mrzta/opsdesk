# Your server, afterwards

Updates, what to do when something is lost or broken, backups, the settings, and a name for your server. "Step 1" and the other steps are those of [SETUP.md](SETUP.md).

## Day to day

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
| Remove it, but keep the server | <code>curl -fsSL https://raw.githubusercontent.com/mrzta/opsdesk-vpn/main/docker/uninstall.sh &#124; sudo sh</code>. It asks first, then removes the program, the admin account, every device and every key. Docker stays |
| Set it up and take it down again and again | the same line with `sudo OPSDESK_UNINSTALL=yes sh` at the end asks nothing. `OPSDESK_KEEP_DATA=1` before `sh` keeps the keys and the account, so the next install is the same VPN. With a name, put `OPSDESK_VPN_ACME=https://acme-staging-v02.api.letsencrypt.org/directory` in `.env` while you try: Let's Encrypt gives a name only a few real certificates a week |

## Back up and move

Back up `/etc/wireguard`, `/etc/opsdesk-vpn`, `/opt/opsdesk` and the volume `opsdesk-state`: they hold every key, so keep the copy safe. To
move to another server, put them there before the first start, or press *Download* at the backup in Settings, choose a password for the file, and choose *Restore a backup here* in the new server's Settings. The accounts of Private Internet Access and of your mail are not in it: add them again, the first with the same place. The mail addresses of people are encrypted in it, and only the same server can read them.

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
- **A reverse proxy on the same server**, like nginx, Caddy or Traefik, has port 443 already. The installer sees that and puts the page behind it: the proxy keeps its certificate, and the installer
  prints the few lines to add to it. It writes `OPSDESK_VPN_CANONICAL_URL` and `OPSDESK_TRUSTED_PROXY` into `.env` by itself. For a proxy in a container or on another machine, put that one's address in
  `OPSDESK_TRUSTED_PROXY` yourself. The VPN never goes through a proxy: its UDP port stays open on the server's own address.
- A first install asks for the name when you run it by hand and gave none.
- After a restart of the machine whoever starts first has port 443, and when that is another program OpsDesk does not start. Then run the line of step 2 again.
- To stop with it, run the line with nothing after `OPSDESK_VPN_DOMAIN=`. Sign in with your password then: a passkey belongs to the name. Devices that joined with an invitation to the name stay connected; when
  somebody signs in on one again, they type the server's address.
