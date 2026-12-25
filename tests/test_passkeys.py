"""Passkeys, end to end over the HTTP routes with real keys and signatures."""

import hashlib
import json
import time
from typing import Any

from conftest import PASSWORD, login, op, open_app, session_csrf, signed_in
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from opsdesk.services.auth import totp_code
from opsdesk.services.passkeys import b64url

RP = "opsdesk.example.org"
ORIGIN = "https://opsdesk.example.org:8090"


class Authenticator:
    """One passkey in a pretend phone or security key."""

    def __init__(self, alg=-7):
        self.alg = alg
        self.key: Any
        if alg == -7:
            self.key = ec.generate_private_key(ec.SECP256R1())
        elif alg == -257:
            self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        else:
            self.key = ed25519.Ed25519PrivateKey.generate()
        self.id = hashlib.sha256(str(id(self)).encode() + str(time.time_ns()).encode()).digest()
        self.count = 0

    def _client_data(self, kind, options, origin):
        data = {"type": kind, "challenge": options["challenge"], "origin": origin, "crossOrigin": False}
        return json.dumps(data).encode()

    def _auth_data(self, flags, rp):
        return hashlib.sha256(rp.encode()).digest() + bytes([flags]) + self.count.to_bytes(4, "big")

    def create(self, options, origin=ORIGIN, rp=RP, flags=0x45):
        auth = self._auth_data(flags, rp) + bytes(16) + len(self.id).to_bytes(2, "big") + self.id
        der = self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return {
            "id": b64url(self.id),
            "clientDataJSON": b64url(self._client_data("webauthn.create", options, origin)),
            "authenticatorData": b64url(auth),
            "publicKey": b64url(der),
            "publicKeyAlgorithm": self.alg,
            "transports": ["internal", "Not A Transport"],
        }

    def get(self, options, origin=ORIGIN, rp=RP, flags=0x05, count=None, forge=False):
        self.count = self.count + 1 if count is None else count
        client_data = self._client_data("webauthn.get", options, origin)
        auth = self._auth_data(flags, rp)
        signed = auth + hashlib.sha256(client_data).digest()
        if forge:
            signed += b"!"
        if self.alg == -7:
            signature = self.key.sign(signed, ec.ECDSA(hashes.SHA256()))
        elif self.alg == -257:
            signature = self.key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
        else:
            signature = self.key.sign(signed)
        return {
            "id": b64url(self.id),
            "clientDataJSON": b64url(client_data),
            "authenticatorData": b64url(auth),
            "signature": b64url(signature),
        }


def test_passkeys_add_sign_in_confirm_and_remove(tmp_path):
    env = {"OPSDESK_VPN_CANONICAL_URL": ORIGIN}
    with open_app(tmp_path, "pk", env=env) as (am, _, client, authed):
        am.limiter.max_fails = 100  # the refusals below are not what is being limited

        def options(c=client):
            token = "t0ken"
            with c.session_transaction() as s:
                token = s.setdefault("csrf", token)
            r = c.post("/login/passkey/options", headers={"X-CSRF-Token": token})
            assert r.status_code == 200, r.get_json()
            return r.get_json()["publicKey"], token

        # The sign-in page offers it only at the address passkeys belong to, and links there elsewhere
        def page(base):
            return client.get("/login", base_url=base).get_data(as_text=True)

        def answer(credential, token, status=401):
            r = client.post(
                "/login/passkey", json={"credential": credential}, headers={"X-CSRF-Token": token}
            )
            assert r.status_code == status, r.get_json()
            assert signed_in(client) == (status == 200)
            return r.get_json()

        def add(key, name, **kw):
            made = op(authed, "security.passkey_begin", password=PASSWORD)["publicKey"]
            assert made["rp"]["id"] == RP and made["authenticatorSelection"]["userVerification"] == "required"
            return op(authed, "security.passkey_add", name=name, credential=key.create(made, **kw))["id"]

        # Nothing to offer yet; adding needs the password, the right address and a checked person
        assert not am.accounts.passkeys()
        assert op(authed, "security.view")["passkeys_why"] == ""
        assert op(authed, "security.confirm_begin")["publicKey"] is None
        op(authed, "security.passkey_begin", 403, password="nope")
        phone, laptop, stick = Authenticator(), Authenticator(-257), Authenticator(-8)
        for bad in ({"origin": "https://evil.example"}, {"rp": "example.org"}, {"flags": 0x41}):
            made = op(authed, "security.passkey_begin", password=PASSWORD)["publicKey"]
            op(authed, "security.passkey_add", 400, name="x", credential=phone.create(made, **bad))
            # the challenge was spent by the refusal
            op(authed, "security.passkey_add", 400, name="x", credential=phone.create(made))
        made = op(authed, "security.passkey_begin", password=PASSWORD)["publicKey"]
        op(authed, "security.passkey_add", 400, name="bad\nname", credential=phone.create(made))
        add(phone, "Phone")
        add(laptop, "Laptop")
        stick_id = add(stick, "Key")
        assert 'id="passkey-signin"' in page(ORIGIN) and "It works at" not in page(ORIGIN)
        other_name = page("https://other.example.org:8090")
        assert 'id="passkey-signin"' not in other_name and ORIGIN + "/login" in other_name
        view = op(authed, "security.view")
        assert [p["name"] for p in view["passkeys"]] == ["Phone", "Laptop", "Key"]
        assert am.accounts.passkeys()[0]["transports"] == ["internal"]
        am.accounts.set_password("admin", PASSWORD)  # a password reset keeps them
        assert len(am.accounts.passkeys(RP)) == 3
        authed = client.application.test_client()
        assert login(authed).status_code == 302

        # Signing in: every algorithm works, each challenge once
        for key in (laptop, stick):
            made, token = options()
            used = key.get(made)
            done = answer(used, token, 200)
            assert done["next"].startswith("/app")
            client.post("/logout", data={"csrf": session_csrf(client)})
            _, token = options()
            answer(used, token)
        made, token = options()
        used = phone.get(made)
        answer(used, token, 200)
        client.post("/logout", data={"csrf": session_csrf(client)})
        with client.session_transaction() as s:
            s["csrf"] = token
        answer(used, token)  # no challenge waiting at all

        messages = set()
        wrong: tuple[dict[str, Any], ...] = (
            {"origin": "https://opsdesk.example.org"},
            {"rp": "evil.example"},
            {"flags": 0x01},
            {"forge": True},
            {"count": 1},  # not higher than the saved counter
        )
        for bad_use in wrong:
            made, token = options()
            messages.add(answer(phone.get(made, **bad_use), token)["error"]["message"])
        made, token = options()
        messages.add(answer(Authenticator().get(made), token)["error"]["message"])  # unknown
        assert len(messages) == 1
        # A challenge made for something else is not a sign-in challenge
        other = op(authed, "security.confirm_begin")["publicKey"]
        _, token = options()
        answer(phone.get(other, count=50), token)

        # A two-factor account signs in with the passkey alone, and the password still works
        secret = am.accounts.begin_totp(time.time())
        assert am.accounts.confirm_totp(totp_code(secret, int(time.time() // 30)), time.time())
        made, token = options()
        answer(phone.get(made, count=60), token, 200)
        client.post("/logout", data={"csrf": session_csrf(client)})
        r = login(client)
        assert r.status_code == 302 and r.headers["Location"].endswith("/login/2fa")
        am.accounts.disable_totp()

        # After 10 minutes backups and vaults ask again; a vault in use keeps the time going
        vault, backup = "/api/v1/files/vault/nothing", "/api/v1/files/backup"
        real = time.time
        now = [0]
        am.patch(time, "time", lambda: real() + now[0])
        assert authed.get(vault).status_code == 404
        for later in (500, 1000):
            now[0] = later
            assert authed.get(vault).status_code == 404
        now[0] = 1700
        for url in (vault, backup, vault + "/backups/20260101-000000"):
            r = authed.get(url)
            assert r.status_code == 403 and r.get_json()["error"]["code"] == "confirm_needed"
        asked = op(authed, "security.confirm_begin")["publicKey"]
        assert len(asked["allowCredentials"]) == 3
        op(authed, "security.confirm", 403, credential=phone.get(asked, forge=True, count=70))
        op(authed, "security.confirm", 403, credential=phone.get(asked, count=71))  # spent
        op(authed, "security.confirm", 403, password="nope")
        asked = op(authed, "security.confirm_begin")["publicKey"]
        op(authed, "security.confirm", credential=phone.get(asked, count=72))
        assert authed.get(vault).status_code == 404
        now[0] = 2400
        assert authed.get(vault).status_code == 403
        op(authed, "security.confirm", password=PASSWORD)
        assert authed.get(vault).status_code == 404
        # (the clock stays ahead: a cookie stamped in the future would be refused)

        # A removed passkey is gone, and removing signs out the other browsers
        assert login(client).status_code == 302
        op(authed, "security.passkey_remove", 403, id=stick_id, password="nope")
        op(authed, "security.passkey_remove", id=stick_id, password=PASSWORD)
        assert signed_in(authed) and not signed_in(client)
        made, token = options()
        answer(stick.get(made, count=90), token)

        # An app token reaches none of it
        raw, _row = am.app_tokens.create("widget", 30)
        app_client = client.application.test_client()
        bearer = {"Authorization": "Bearer " + raw}
        for url in ("/login/passkey/options", "/login/passkey", "/api/v1/ops/security.confirm"):
            assert app_client.post(url, json={}, headers=bearer).status_code == 403
        assert app_client.get(vault, headers=bearer).status_code == 403

        # Refusals are limited, and the log never holds key material
        am.limiter.max_fails = 1
        made, token = options()
        answer(phone.get(made, forge=True), token)
        r = client.post("/login/passkey", json={}, headers={"X-CSRF-Token": token})
        assert r.status_code == 429 and r.headers["Retry-After"]
        log = (tmp_path / "pk" / "actions.log").read_text()
        assert "passkey_add" in log and "passkey_remove" in log and "passkey failed" in log
        assert b64url(phone.id) not in log

        # The command line forgets them all and signs everyone out
        from opsdesk.web.factory import set_password_cli

        set_password_cli(["--remove-passkeys"], am.config)
        assert not am.accounts.passkeys() and not signed_in(authed)
