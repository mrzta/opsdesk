# Sent on every outbound HTTP request. Some services sit behind Cloudflare, which blocks
# Python's default "Python-urllib" user agent with a 403 (error 1010) before the key is read.
USER_AGENT = "OpsDesk-VPN"
