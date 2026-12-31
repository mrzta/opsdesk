# cloudflare-ddns

Keeps a name of your domain at Cloudflare pointing at a machine whose address on the internet changes, like a server at home. It is a small
program of its own, in a container of its own: it has nothing to do with OpsDesk VPN, and is useful for anything you run at home.

Every five minutes it asks Cloudflare which address this machine is seen with. Is it another one than the record of your name says? Then it
changes the record. While nothing changes, it leaves Cloudflare's API alone.

## Start it

1. **Make a token** at [dash.cloudflare.com](https://dash.cloudflare.com/profile/api-tokens): *My Profile*, *API Tokens*, *Create Token*, the template
   **Edit zone DNS**, and under *Zone Resources* only your domain. It can change the DNS records of that one domain, and nothing else.
2. **Run this line** on the machine, which needs Docker:

   ```sh
   curl -fsSL https://raw.githubusercontent.com/mrzta/opsdesk-vpn/main/ddns/install.sh | sudo sh
   ```

   It asks for the name, like `home.example.com`, and for the token. It tries both once at Cloudflare, and only then starts the container.

*You see:* `home.example.com: new A record, 203.0.113.7`, or `A is now …, and was …`. From then on the container always comes back by itself
(`--restart always`), also after a restart of the machine, and only says something when the address changes or when something is wrong:
`docker logs cloudflare-ddns`.

- **To update it,** run the same line again. It asks nothing.
- **Another name or token:** the same line, with `sudo DDNS_ASK=1 sh` at the end.
- **Without questions,** for a script of your own: `sudo DDNS_NAME=home.example.com sh` at the end, with the token in `/opt/cloudflare-ddns/cloudflare.token`.
- **To remove it:** `docker rm -f cloudflare-ddns`, and delete the folder `/opt/cloudflare-ddns`. The record at Cloudflare stays as it is.

The token is in `/opt/cloudflare-ddns/cloudflare.token`, which only root can read. A wrong name or token changes nothing on the machine.

### With Compose, by hand

With [`compose.yaml`](compose.yaml), in a folder of your own:

```sh
mkdir cloudflare-ddns && cd cloudflare-ddns
curl -fsSLO https://raw.githubusercontent.com/mrzta/opsdesk-vpn/main/ddns/compose.yaml
echo "DDNS_NAME=home.example.com" > .env
(umask 077; cat > cloudflare.token)   # paste the token, press Enter, then Ctrl+D
docker compose up -d
```

## Settings

| | |
|---|---|
| `DDNS_NAME` | the name, like `home.example.com`. Several with commas between them. A name that has no record yet gets one |
| `CLOUDFLARE_API_TOKEN_FILE` | a file with the token and nothing else |
| `CLOUDFLARE_API_TOKEN` | or the token itself. A file is better: what is in the environment shows in `docker inspect` |
| `DDNS_IPV6=1` | the `AAAA` record too. The container then needs IPv6 itself: with Docker that mostly means `network_mode: host` |
| `DDNS_EVERY=5m` | how often it looks, from `1m` to `24h` |

`--once` looks one time and ends: with 0 when the name points here now, with 1 when not. That is for a timer of your own, or to try a token.

## What it does and does not do

- **Only the address of the record changes.** How long it counts (TTL) and whether Cloudflare's proxy stands in between stay as you chose them. A
  record that it makes itself is *DNS only*, with a TTL of one minute.
- **Behind Cloudflare's proxy** (the orange cloud) only web pages get through. It says so once, because a VPN, SSH or a game needs *DNS only*.
- **It never guesses.** With two records of the same name it changes neither, and says so. An answer that is not an address of the internet is not used.
- **The token** is sent to `api.cloudflare.com` only, also when that answers with a redirect, and is in no line that it logs.
- **It has no rights:** the image is one program and the list of certificate authorities, without a shell. In `compose.yaml` it runs as root in name
  only, so that it can read a token file that is for root alone, with every capability taken away and a file system that it can not write.
- When something does not work it tries again after a minute, and says what is wrong once, not every minute.

## Build it yourself

From the top of this repository, with Docker, or with Go alone:

```sh
docker build -f ddns/Dockerfile -t cloudflare-ddns .
go build ./cmd/cloudflare-ddns
```

The code is in [`internal/ddns`](../internal/ddns/ddns.go), with its tests. `.github/workflows/ddns.yml` builds, tries and scans the image for every
change to it, and publishes it from `main` for Intel or AMD and for ARM (a Raspberry Pi). It is under the same [licence](../LICENSE) as the rest.
