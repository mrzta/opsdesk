# OpsDesk VPN behind a reverse proxy

A reverse proxy is a web server in front of other ones, like nginx, Caddy, Traefik or Cloudflare. It has the name and the certificate, and
passes each visit on. This page is for a server where one is there already, or where you want one.

You do not need one. Without it OpsDesk gets a certificate for its name by itself: see [A name for your server](SERVER.md#a-name-for-your-server).

## What goes through it, and what never does

| | Goes through the proxy | Where it goes |
|---|---|---|
| The page: the web interface, invitations, what the apps ask | yes | `https://vpn.example.com`, port 443 of the proxy |
| The VPN itself: WireGuard | **never** | UDP port 51820, on the server's own address |

WireGuard is UDP, and a reverse proxy for websites only passes HTTPS on. So the VPN's port stays open to the internet on the server
itself, and devices connect to the server's own address. That is also why the VPN works when the name or the proxy does not.

- **Cloudflare with the orange cloud** is such a proxy. The page can be behind it. The address that devices connect to can not be a name
  with the orange cloud: take the server's own address, or a name with the grey cloud (DNS only).
- The server tells the apps its own addresses (`OPSDESK_VPN_ADDRESSES` in `.env` adds to them), so a device that is connected goes on
  when the name is not found.

## On the same server: the installer does it

Run the installer with the name. It sees that another program has port 443 and puts the page behind it:

```sh
curl -fsSL https://raw.githubusercontent.com/mrzta/opsdesk-vpn/main/docker/install.sh | sudo OPSDESK_VPN_DOMAIN=vpn.example.com sh
```

It writes two lines into `/opt/opsdesk/.env`, marked `# by the installer`, and prints what to add to the proxy:

- `OPSDESK_VPN_CANONICAL_URL=https://vpn.example.com`: the address of the page. Invitations and links have it, and a browser that comes by
  the server's number is sent there.
- `OPSDESK_TRUSTED_PROXY=172.18.0.1`: who may say where a visit really came from. It is the first address of the container's network,
  which is how everything from this server itself reaches the container.

The installer does not change the files of your proxy. Add the lines yourself, and reload the proxy.

The page has a certificate of its own, which the proxy does not know. On the same server the connection between the two never leaves the
machine, so the proxy may skip that check. `203.0.113.10:8090` below is the address that the installer printed.

### nginx

In the `server` block that has the name and its certificate:

```nginx
location / {
    proxy_pass https://203.0.113.10:8090;
    proxy_ssl_verify off;
    proxy_http_version 1.1;
    proxy_buffering off;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
}
```

`proxy_buffering off` lets the page show what changes at once. The server reads two of the headers: `X-Forwarded-Host` for the name in
the address bar, and `X-Forwarded-For` for who asks. Of a list in `X-Forwarded-For` it believes only what a trusted proxy added.

### Caddy

```caddy
vpn.example.com {
    reverse_proxy https://203.0.113.10:8090 {
        transport http {
            tls_insecure_skip_verify
        }
    }
}
```

Caddy sets the headers by itself.

### Traefik

In a file of the file provider:

```yaml
http:
  routers:
    opsdesk:
      rule: "Host(`vpn.example.com`)"
      service: opsdesk
      tls:
        certResolver: letsencrypt
  services:
    opsdesk:
      loadBalancer:
        serversTransport: opsdesk
        servers:
          - url: "https://203.0.113.10:8090"
  serversTransports:
    opsdesk:
      insecureSkipVerify: true
```

## In a container, or on another machine

The installer can not see such a proxy, and does not know its address. Write the two lines yourself, then run the installer again without
a name, or `cd /opt/opsdesk && docker compose up -d`:

```sh
OPSDESK_VPN_CANONICAL_URL=https://vpn.example.com
OPSDESK_TRUSTED_PROXY=192.168.1.5
```

- `OPSDESK_TRUSTED_PROXY` is the address that the proxy's connections come from, as the server sees it. More than one, or a network like
  `172.20.0.0/16`, also goes, with a space in between.
- Name only your own proxy there. Whoever is trusted may say that a visit came from any address, and the limits on wrong passwords go by
  that address.
- The page must be reachable for the proxy: it opens on the server's address, port 8090. Close that port to the internet in the firewall
  of your hosting company when only the proxy should get to it, and leave UDP 51820 open.
- Between two machines the connection does leave the machine. Then let the proxy check the server's certificate and not skip that:
  `docker exec opsdesk cat /var/lib/opsdesk-vpn/tls/cert.pem > opsdesk.pem` gives the file to trust. In nginx that is
  `proxy_ssl_trusted_certificate opsdesk.pem;` with `proxy_ssl_verify on;`. The certificate is for the server's addresses, so the proxy
  has to ask by the address, as above.

## Does it work?

```sh
# 200: the proxy passes the page on
curl -s -o /dev/null -w '%{http_code}\n' https://vpn.example.com/login
# https://vpn.example.com/login: the server knows its name, and sends a visit by its number there
curl -sk -o /dev/null -w '%{redirect_url}\n' https://203.0.113.10:8090/login
# the two lines
grep -E 'CANONICAL_URL|TRUSTED_PROXY' /opt/opsdesk/.env
```

On the page, *Settings*, *Web interface* shows the address of the page. A new invitation has the name in it.

| You see | It is |
|---|---|
| The browser goes round in circles | the proxy does not pass the name on: `Host` or `X-Forwarded-Host` has to be the name, and the proxy's address has to be in `OPSDESK_TRUSTED_PROXY` |
| 502 or "bad gateway" | the proxy does not reach port 8090: the address is wrong, or the proxy checks the certificate and does not know it |
| Everybody seems to come from one address, and one wrong password locks all out | `OPSDESK_TRUSTED_PROXY` does not have the proxy's address |
| The page works and the VPN does not connect | UDP 51820 is closed, or devices were given a name that leads to the proxy. *Settings*, *VPN server* has the address that devices connect to |

## Stop with it

- Port 443 is free again and OpsDesk should have the name itself: run the installer with the name. It takes its two lines out of `.env`
  and gets a certificate.
- No name at all: run it with nothing after `OPSDESK_VPN_DOMAIN=`.
