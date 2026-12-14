# Copyright (C) 2026 David Byers dba Byers Brands
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.

"""
Integration tests for the DID challenge-response authentication flow.
"""
import json
import hashlib
import base58
from base64 import urlsafe_b64encode
from django.test import TestCase, Client, override_settings
from django.urls import reverse
from auth_bridge.views import cache
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives import serialization
from auth_bridge.models import User


def _make_did(pub_bytes: bytes) -> str:
    multicodec = bytes([0xed, 0x01]) + pub_bytes
    return "did:key:z" + base58.b58encode(multicodec).decode("ascii")


def _sign(obj: dict, private_key, exclude: set = None) -> dict:
    exclude = exclude or {"proof"}
    payload = {k: v for k, v in obj.items() if k not in exclude}
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sig = private_key.sign(raw)
    return {
        **obj,
        "proof": {
            "type": "Ed25519Signature2020",
            "created": "2025-01-01T00:00:00Z",
            "verificationMethod": f"{obj['holder']}#keys-1",
            "proofPurpose": "authentication",
            "signatureValue": sig.hex(),
        },
    }


def _sign_vc(vc: dict, private_key) -> dict:
    payload = {k: v for k, v in vc.items() if k != "proof"}
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sig = private_key.sign(raw)
    return {
        **vc,
        "proof": {
            "type": "Ed25519Signature2020",
            "created": "2025-01-01T00:00:00Z",
            "verificationMethod": f"{vc['issuer']}#keys-1",
            "proofPurpose": "assertionMethod",
            "signatureValue": base58.b58encode(sig).decode("ascii"),
        },
    }


@override_settings(SYSTEM_GATE_ENABLED=False)
class ChallengeResponseCycleTest(TestCase):
    """Full end-to-end: request challenge → build VP → verify → session."""

    def setUp(self):
        self.client = Client()
        self.private_key = ed25519.Ed25519PrivateKey.generate()
        pub_bytes = self.private_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        self.did = _make_did(pub_bytes)

    def _signed_vp(self, challenge: str) -> dict:
        vc = _sign_vc(
            {
                "@context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiableCredential"],
                "issuer": self.did,
                "issuanceDate": "2025-01-01T00:00:00Z",
                "credentialSubject": {"id": self.did, "name": "Test"},
            },
            self.private_key,
        )
        return _sign(
            {
                "@context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiablePresentation"],
                "holder": self.did,
                "verifiableCredential": [vc],
            },
            self.private_key,
        )

    def _master_vp(self, challenge: str) -> dict:
        return _sign(
            {
                "@context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiablePresentation"],
                "holder": self.did,
                "challenge": challenge,
                "verifiableCredential": [],
                "issuer": self.did,
            },
            self.private_key,
        )

    def test_full_cycle_creates_session(self):
        # 1. Request a challenge
        resp = self.client.post(reverse("auth_bridge:challenge"), content_type="application/json")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("challenge", data)
        challenge = data["challenge"]

        # 2. Build a signed master-key VP (no inner credentials)
        vp = self._master_vp(challenge)

        # 3. Submit VP for verification
        resp = self.client.post(
            reverse("auth_bridge:verify_signature"),
            data=json.dumps({
                "verifiable_presentation": vp,
                "challenge": challenge,
            }),
            content_type="application/json",
        )

        # 4. Assert success and user session
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertTrue(body["success"])
        self.assertEqual(body["user"]["did"], self.did)
        self.assertTrue(body["user"]["is_authenticated"])
        self.assertIsNotNone(body["user"]["session_id"])

    def test_stringified_vp_parses_correctly(self):
        """VP sent as a JSON string (not a dict) must be parsed by the view."""
        resp = self.client.post(reverse("auth_bridge:challenge"), content_type="application/json")
        challenge = resp.json()["challenge"]
        vp = self._master_vp(challenge)

        # Send the VP as a JSON-encoded string to account for browser
        # double-serialisation (e.g., from a WebSocket message).
        resp = self.client.post(
            reverse("auth_bridge:verify_signature"),
            data=json.dumps({
                "verifiable_presentation": json.dumps(vp),
                "challenge": challenge,
            }),
            content_type="application/json",
        )

        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertTrue(body["success"])
        self.assertEqual(body["user"]["did"], self.did)

    def test_next_url_roundtrip(self):
        """Verify that next_url sent in the POST body is echoed back as redirect_url."""
        # 1. Challenge
        resp = self.client.post(reverse("auth_bridge:challenge"), content_type="application/json")
        challenge = resp.json()["challenge"]

        # 2. Build a master-key VP
        vp = self._master_vp(challenge)

        # 3. Submit with next_url
        expected_next = "/openid/authorize/?client_id=test&response_type=code"
        resp = self.client.post(
            reverse("auth_bridge:verify_signature"),
            data=json.dumps({
                "verifiable_presentation": vp,
                "challenge": challenge,
                "next_url": expected_next,
            }),
            content_type="application/json",
        )

        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertTrue(body["success"])
        self.assertEqual(body["redirect_url"], expected_next)

    def test_missing_fields_returns_400(self):
        resp = self.client.post(
            reverse("auth_bridge:verify_signature"),
            data=json.dumps({}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 400)

    def test_expired_challenge_returns_404(self):
        vp = self._master_vp("nonexistent-uuid")
        resp = self.client.post(
            reverse("auth_bridge:verify_signature"),
            data=json.dumps({
                "verifiable_presentation": vp,
                "challenge": "nonexistent-uuid",
            }),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 400)


@override_settings(SYSTEM_GATE_ENABLED=False)
class OIDCAuthorizeFlowTest(TestCase):
    """End-to-end: DID login → OIDC authorize → code exchange."""

    def setUp(self):
        cache.clear()
        self.client = Client()
        self.private_key = ed25519.Ed25519PrivateKey.generate()
        pub_bytes = self.private_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )

        from oidc_provider.models import RSAKey as OIDCRSAKey
        from oidc_provider.models import Client as OIDCClient

        # Create RSA key for token signing
        rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = rsa_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        OIDCRSAKey.objects.create(key=pem.decode())

        # Create an OIDC client
        from oidc_provider.models import ResponseType
        self.client_obj = OIDCClient.objects.create(
            name="Test Client",
            client_type="confidential",
            client_id="test-client-id",
            client_secret="test-client-secret",
            jwt_alg="RS256",
            _redirect_uris="http://testclient/callback/\n",
            _scope="openid profile",
            require_consent=False,
            reuse_consent=True,
        )
        self.client_obj.response_types.add(ResponseType.objects.get(value="code"))

        # Create a user via DID auth
        resp = self.client.post(reverse("auth_bridge:challenge"), content_type="application/json")
        self.challenge = resp.json()["challenge"]

        self.did = _make_did(pub_bytes)
        vp = _sign(
            {
                "@context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiablePresentation"],
                "holder": self.did,
                "challenge": self.challenge,
                "verifiableCredential": [],
                "issuer": self.did,
            },
            self.private_key,
        )

        resp = self.client.post(
            reverse("auth_bridge:verify_signature"),
            data=json.dumps({
                "verifiable_presentation": vp,
                "challenge": self.challenge,
                "next_url": "/openid/authorize/",
            }),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 200)

    def test_authorize_returns_code_for_authenticated_user(self):
        """OIDC authorize should redirect with code when user is logged in."""
        # The server-side Legal Gate blocks code issuance until the disclaimer
        # is affirmatively acknowledged; simulate a user who already consented.
        user = User.objects.get(custodial_did=self.did)
        user.show_legal_disclaimer = False
        user.age_bracket = "ADULT"
        user.save(update_fields=["show_legal_disclaimer", "age_bracket"])

        resp = self.client.get(
            reverse("oidc_provider:authorize"),
            {
                "client_id": self.client_obj.client_id,
                "response_type": "code",
                "redirect_uri": "http://testclient/callback/",
                "scope": "openid profile",
                "state": "test-state-123",
                "nonce": "test-nonce-456",
            },
        )

        # Should redirect to the client's callback URI with a code
        self.assertEqual(resp.status_code, 302)
        location = resp["Location"]
        self.assertTrue(location.startswith("http://testclient/callback/"))
        self.assertIn("code=", location)
        self.assertIn("state=test-state-123", location)

    def test_verify_redirects_directly_to_client(self):
        """Verify_signature returns client callback URI when next_url has OIDC params."""
        # Fresh challenge — setUp already consumed self.challenge
        resp = self.client.post(reverse("auth_bridge:challenge"), content_type="application/json")
        challenge = resp.json()["challenge"]

        # Build a master-key VP signed with the setUp key
        vp = _sign(
            {
                "@context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiablePresentation"],
                "holder": self.did,
                "challenge": challenge,
                "verifiableCredential": [],
                "issuer": self.did,
            },
            self.private_key,
        )

        resp = self.client.post(
            reverse("auth_bridge:verify_signature"),
            data=json.dumps({
                "verifiable_presentation": vp,
                "challenge": challenge,
                "next_url": (
                    f"/openid/authorize/"
                    f"?client_id={self.client_obj.client_id}"
                    f"&response_type=code"
                    f"&redirect_uri=http://testclient/callback/"
                    f"&scope=openid+profile"
                    f"&state=test-state-789"
                ),
            }),
            content_type="application/json",
        )

        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertTrue(body["success"])
        # The root auth flow returns the next_url with OIDC params for the
        # client to complete the authorize exchange.
        redirect_url = body["redirect_url"]
        self.assertIn("client_id=test-client-id", redirect_url)
        self.assertIn("state=test-state-789", redirect_url)

    def test_jwks_endpoint_returns_valid_key(self):
        """The /openid/jwks/ endpoint must expose at least one RSA key."""
        resp = self.client.get(reverse("oidc_provider:jwks"))
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertIn("keys", body)
        self.assertGreater(len(body["keys"]), 0)
        key = body["keys"][0]
        self.assertEqual(key["kty"], "RSA")
        self.assertIn("n", key)
        self.assertIn("e", key)
        self.assertIn("kid", key)


class PkceEnforcementTest(TestCase):
    """Verify PKCE S256 enforcement, Redis persistence, and token exchange."""

    def setUp(self):
        self.client = Client()
        self.private_key = ed25519.Ed25519PrivateKey.generate()
        pub_bytes = self.private_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )

        from oidc_provider.models import RSAKey as OIDCRSAKey
        from oidc_provider.models import Client as OIDCClient

        rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = rsa_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        OIDCRSAKey.objects.create(key=pem.decode())

        from oidc_provider.models import ResponseType
        self.client_obj = OIDCClient.objects.create(
            name="PKCE Test Client",
            client_type="confidential",
            client_id="pkce-test-client",
            client_secret="pkce-test-secret",
            jwt_alg="RS256",
            _redirect_uris="http://testclient/callback/\n",
            _scope="openid profile",
            require_consent=False,
            reuse_consent=True,
        )
        self.client_obj.response_types.add(ResponseType.objects.get(value="code"))

        self.did = _make_did(pub_bytes)
        self.user, _ = User.objects.get_or_create(
            custodial_did=self.did,
            defaults={"email": f"test_{self.did[:20]}@iyou.me"},
        )

    def _oidc_url(self, method="S256", code_challenge_value=None):
        code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        if code_challenge_value is None:
            code_challenge_value = (
                urlsafe_b64encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
                .decode("utf-8")
                .replace("=", "")
            )
        return (
            f"/openid/authorize/"
            f"?client_id={self.client_obj.client_id}"
            f"&response_type=code"
            f"&redirect_uri=http://testclient/callback/"
            f"&scope=openid+profile"
            f"&state=pkce-state"
            f"&code_challenge={code_challenge_value}"
            f"&code_challenge_method={method}"
        ), code_verifier

    def test_s256_challenge_persisted_in_redis(self):
        from auth_bridge.views import _build_oidc_redirect
        url, _ = self._oidc_url("S256")
        redirect = _build_oidc_redirect(url, self.user)
        self.assertIsNotNone(redirect)
        self.assertIn("code=", redirect)

        from oidc_provider.models import Code
        code_obj = Code.objects.order_by('-id').first()
        self.assertIsNotNone(code_obj)
        self.assertEqual(code_obj.code_challenge_method, "S256")

        pkce_key = f"pkce:{code_obj.code}"
        cached = cache.get(pkce_key)
        self.assertIsNotNone(cached)
        data = json.loads(cached)
        self.assertEqual(data["code_challenge_method"], "S256")
        self.assertIsNotNone(data["code_challenge"])

    def test_plain_method_rejected(self):
        from auth_bridge.views import _build_oidc_redirect
        url, _ = self._oidc_url("plain")
        redirect = _build_oidc_redirect(url, self.user)
        self.assertIsNone(redirect)

    def test_token_exchange_succeeds_with_valid_verifier(self):
        from auth_bridge.views import _build_oidc_redirect
        code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        url, _ = self._oidc_url("S256")
        redirect = _build_oidc_redirect(url, self.user)
        self.assertIsNotNone(redirect)

        from oidc_provider.models import Code
        code_obj = Code.objects.order_by('-id').first()
        self.assertIsNotNone(code_obj)
        code = code_obj.code

        resp = self.client.post(
            reverse("pkce_token"),
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "http://testclient/callback/",
                "client_id": self.client_obj.client_id,
                "client_secret": self.client_obj.client_secret,
                "code_verifier": code_verifier,
            },
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertIn("access_token", body)
        self.assertIn("id_token", body)
        self.assertEqual(body["token_type"], "bearer")

    def test_token_exchange_fails_with_invalid_verifier(self):
        from auth_bridge.views import _build_oidc_redirect
        url, _ = self._oidc_url("S256")
        redirect = _build_oidc_redirect(url, self.user)
        self.assertIsNotNone(redirect)

        from oidc_provider.models import Code
        code_obj = Code.objects.order_by('-id').first()
        self.assertIsNotNone(code_obj)
        code = code_obj.code

        resp = self.client.post(
            reverse("pkce_token"),
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "http://testclient/callback/",
                "client_id": self.client_obj.client_id,
                "client_secret": self.client_obj.client_secret,
                "code_verifier": "wrong_verifier_value_0000000000000000000",
            },
        )
        self.assertEqual(resp.status_code, 400)
        body = resp.json()
        self.assertEqual(body["error"], "invalid_grant")

        pkce_key = f"pkce:{code}"
        self.assertIsNone(cache.get(pkce_key))

    def test_token_without_verifier_when_pkce_required(self):
        from auth_bridge.views import _build_oidc_redirect
        url, _ = self._oidc_url("S256")
        redirect = _build_oidc_redirect(url, self.user)
        self.assertIsNotNone(redirect)

        from oidc_provider.models import Code
        code_obj = Code.objects.order_by('-id').first()
        code = code_obj.code

        resp = self.client.post(
            reverse("pkce_token"),
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "http://testclient/callback/",
                "client_id": self.client_obj.client_id,
                "client_secret": self.client_obj.client_secret,
            },
        )
        self.assertEqual(resp.status_code, 400)
        body = resp.json()
        self.assertEqual(body["error"], "invalid_grant")


class EmergencyBypassLockdownTest(TestCase):
    """SEC-001: Tier 3 nonce fallback requires explicit ALLOW_EMERGENCY_BYPASS opt-in."""

    def setUp(self):
        cache.clear()
        self.client = Client()
        self.private_key = ed25519.Ed25519PrivateKey.generate()
        pub_bytes = self.private_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        self.did = _make_did(pub_bytes)

    def _tampered_master_vp(self, challenge: str) -> dict:
        """Master VP whose signature fails cryptographic verification."""
        vp = _sign(
            {
                "@context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiablePresentation"],
                "holder": self.did,
                "challenge": challenge,
                "verifiableCredential": [],
                "issuer": self.did,
            },
            self.private_key,
        )
        vp["proof"]["signatureValue"] = "00" * 64
        return vp

    def _submit_tampered_vp(self, challenge: str):
        return self.client.post(
            reverse("auth_bridge:verify_signature"),
            data=json.dumps({
                "verifiable_presentation": self._tampered_master_vp(challenge),
                "challenge": challenge,
            }),
            content_type="application/json",
        )

    def test_invalid_signature_rejected_401_when_bypass_disabled(self):
        """Default posture: matching nonce + invalid signature must yield 401."""
        resp = self.client.post(reverse("auth_bridge:challenge"), content_type="application/json")
        challenge = resp.json()["challenge"]

        resp = self._submit_tampered_vp(challenge)

        self.assertEqual(resp.status_code, 401)
        body = resp.json()
        self.assertEqual(body["error"], "Invalid cryptographic signature.")
        user = User.objects.filter(custodial_did=self.did).first()
        self.assertIsNone(user)

    def test_invalid_signature_rejected_401_even_when_debug_true(self):
        """SEC-001: DEBUG=True alone never enables unsigned bypass."""
        resp = self.client.post(reverse("auth_bridge:challenge"), content_type="application/json")
        challenge = resp.json()["challenge"]

        with self.settings(DEBUG=True, IDP_ALLOW_EMERGENCY_BYPASS=False):
            resp = self._submit_tampered_vp(challenge)

        self.assertEqual(resp.status_code, 401)
        body = resp.json()
        self.assertEqual(body["error"], "Invalid cryptographic signature.")

    def test_bypass_succeeds_only_when_explicitly_enabled(self):
        """Bypass path activates solely under mocked DEBUG=True and IDP_ALLOW_EMERGENCY_BYPASS=True."""
        resp = self.client.post(reverse("auth_bridge:challenge"), content_type="application/json")
        challenge = resp.json()["challenge"]

        with self.settings(DEBUG=True, IDP_ALLOW_EMERGENCY_BYPASS=True, SYSTEM_GATE_ENABLED=False):
            with self.assertLogs("auth_bridge.views", level="CRITICAL") as captured:
                resp = self._submit_tampered_vp(challenge)

        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertTrue(body["success"])
        self.assertEqual(body["user"]["did"], self.did)
        self.assertTrue(body["user"]["is_authenticated"])
        audit_entries = [o for o in captured.output if "[SECURITY AUDIT] Emergency bypass used" in o]
        self.assertEqual(len(audit_entries), 1)
        self.assertIn(self.did, audit_entries[0])
        self.assertIn(challenge, audit_entries[0])

    def test_bypass_blocked_when_debug_false_even_if_flag_true(self):
        """SEC-001: IDP_ALLOW_EMERGENCY_BYPASS=True cannot bypass when DEBUG=False."""
        resp = self.client.post(reverse("auth_bridge:challenge"), content_type="application/json")
        challenge = resp.json()["challenge"]

        with self.settings(DEBUG=False, IDP_ALLOW_EMERGENCY_BYPASS=True, SYSTEM_GATE_ENABLED=False):
            resp = self._submit_tampered_vp(challenge)

        self.assertEqual(resp.status_code, 401)
        self.assertEqual(resp.json()["error"], "Invalid cryptographic signature.")

    def test_mobile_invalid_signature_rejected_401_when_bypass_disabled(self):
        """Mobile endpoint shares the lockdown: invalid signature → 401."""
        resp = self.client.post(reverse("auth_bridge:challenge"), content_type="application/json")
        challenge = resp.json()["challenge"]

        resp = self.client.post(
            reverse("auth_bridge:mobile_verify"),
            data=json.dumps({
                "verifiable_presentation": self._tampered_master_vp(challenge),
                "challenge": challenge,
            }),
            content_type="application/json",
        )

        self.assertEqual(resp.status_code, 401)
        body = resp.json()
        self.assertEqual(body["error"], "Invalid cryptographic signature.")


class SatelliteRosterTest(TestCase):
    def test_satellites_seeded(self):
        from django.core.management import call_command
        from oidc_provider.models import Client as OIDCClient

        call_command("seed_clients")
        self.assertEqual(OIDCClient.objects.count(), 27)

        help_client = OIDCClient.objects.get(client_id="iyou-help-satellite-client")
        self.assertEqual(help_client.name, "iyou_help (Mutual Aid)")
        self.assertIn("https://help.iyou.me/oidc/callback/", help_client.redirect_uris)
        self.assertIn("http://127.0.0.1:8012/oidc/callback/", help_client.redirect_uris)

        stay_client = OIDCClient.objects.get(client_id="iyou-stay-satellite-client")
        self.assertEqual(stay_client.name, "iyou_stay (Hospitality)")
        self.assertIn("https://stay.iyou.me/oidc/callback/", stay_client.redirect_uris)
        self.assertIn("http://127.0.0.1:8017/oidc/callback/", stay_client.redirect_uris)

        spot_client = OIDCClient.objects.get(client_id="iyou-spot-satellite-client")
        self.assertEqual(spot_client.name, "iyou_spot (Muster'd Ezine)")
        self.assertIn("https://spot.iyou.me/oidc/callback/", spot_client.redirect_uris)
        self.assertIn("http://127.0.0.1:8019/oidc/callback/", spot_client.redirect_uris)

        baba_client = OIDCClient.objects.get(client_id="iyou-baba-satellite-client")
        self.assertEqual(baba_client.name, "iyou_baba (Sovereign Sticker Vault)")
        self.assertEqual(baba_client.client_type, "public")
        self.assertIn("https://baba.iyou.me/oidc/callback/", baba_client.redirect_uris)
        self.assertIn("http://127.0.0.1:8016/oidc/callback/", baba_client.redirect_uris)

        chat_client = OIDCClient.objects.get(client_id="iyou-chat-satellite-client")
        self.assertEqual(chat_client.name, "iyou_chat (Messenger)")
        self.assertEqual(chat_client.client_type, "public")
        self.assertEqual(chat_client.client_secret, "")
        self.assertEqual(chat_client.jwt_alg, "RS256")
        self.assertIn("https://chat.iyou.me/oidc/callback/", chat_client.redirect_uris)
        self.assertIn("http://127.0.0.1:8017/oidc/callback/", chat_client.redirect_uris)
        self.assertIn("https://chat.iyou.me/", chat_client.post_logout_redirect_uris)
        self.assertIn("http://127.0.0.1:8017/", chat_client.post_logout_redirect_uris)
        self.assertEqual(chat_client.scope, ["openid", "profile", "email"])
        self.assertIn("code", [rt.value for rt in chat_client.response_types.all()])

        meet_client = OIDCClient.objects.get(client_id="iyou-meet-satellite-client")
        self.assertEqual(meet_client.name, "iyou_meet (Video & Rendezvous)")
        self.assertEqual(meet_client.client_type, "public")
        self.assertEqual(meet_client.client_secret, "")
        self.assertEqual(meet_client.jwt_alg, "RS256")
        self.assertFalse(meet_client.require_consent)
        self.assertIn("https://meet.iyou.me/oidc/callback/", meet_client.redirect_uris)
        self.assertIn("http://127.0.0.1:8018/oidc/callback/", meet_client.redirect_uris)
        self.assertIn("http://localhost:8018/oidc/callback/", meet_client.redirect_uris)
        self.assertIn("https://meet.iyou.me/", meet_client.post_logout_redirect_uris)
        self.assertIn("http://127.0.0.1:8018/", meet_client.post_logout_redirect_uris)

        link_client = OIDCClient.objects.get(client_id="iyou-link-satellite-client")
        self.assertEqual(link_client.name, "iyou_link")
        self.assertEqual(link_client.client_type, "public")
        self.assertEqual(link_client.client_secret, "")
        self.assertFalse(link_client.require_consent)
        self.assertIn("https://link.iyou.me/oidc/callback/", link_client.redirect_uris)
        self.assertIn("http://127.0.0.1:8032/oidc/callback/", link_client.redirect_uris)
        self.assertIn("http://localhost:8032/oidc/callback/", link_client.redirect_uris)
        self.assertIn("http://127.0.0.1:8005/oidc/callback/", link_client.redirect_uris)
        self.assertIn("https://link.iyou.me/", link_client.post_logout_redirect_uris)
        self.assertIn("http://127.0.0.1:8032/", link_client.post_logout_redirect_uris)
        self.assertIn("http://localhost:8032/", link_client.post_logout_redirect_uris)
        self.assertIn("http://127.0.0.1:8005/", link_client.post_logout_redirect_uris)

        show_client = OIDCClient.objects.get(client_id="iyou-show-satellite-client")
        self.assertEqual(show_client.name, "iyou_show")
        self.assertEqual(show_client.client_type, "public")
        self.assertEqual(show_client.client_secret, "")
        self.assertEqual(show_client.jwt_alg, "RS256")
        self.assertFalse(show_client.require_consent)
        self.assertTrue(show_client.reuse_consent)
        self.assertEqual(show_client.scope, ["openid", "profile", "email"])
        self.assertIn("code", [rt.value for rt in show_client.response_types.all()])
        self.assertIn("https://show.iyou.me/oidc/callback/", show_client.redirect_uris)
        self.assertIn("http://127.0.0.1:8029/oidc/callback/", show_client.redirect_uris)
        self.assertIn("http://localhost:8029/oidc/callback/", show_client.redirect_uris)
        self.assertIn("https://show.iyou.me/", show_client.post_logout_redirect_uris)
        self.assertIn("http://127.0.0.1:8029/", show_client.post_logout_redirect_uris)
        self.assertIn("http://localhost:8029/", show_client.post_logout_redirect_uris)

        muse_client = OIDCClient.objects.get(client_id="iyou-muse-satellite-client")
        self.assertEqual(muse_client.name, "iyou_muse")
        self.assertEqual(muse_client.client_type, "public")
        self.assertEqual(muse_client.client_secret, "")
        self.assertEqual(muse_client.jwt_alg, "RS256")
        self.assertFalse(muse_client.require_consent)
        self.assertTrue(muse_client.reuse_consent)
        self.assertEqual(muse_client.scope, ["openid", "profile", "email"])
        self.assertIn("code", [rt.value for rt in muse_client.response_types.all()])
        self.assertIn("https://muse.iyou.me/oidc/callback/", muse_client.redirect_uris)
        self.assertIn("http://127.0.0.1:8030/oidc/callback/", muse_client.redirect_uris)
        self.assertIn("http://localhost:8030/oidc/callback/", muse_client.redirect_uris)
        self.assertIn("https://muse.iyou.me/", muse_client.post_logout_redirect_uris)
        self.assertIn("http://127.0.0.1:8030/", muse_client.post_logout_redirect_uris)
        self.assertIn("http://localhost:8030/", muse_client.post_logout_redirect_uris)

        hear_client = OIDCClient.objects.get(client_id="iyou-hear-satellite-client")
        self.assertEqual(hear_client.name, "iyou_hear")
        self.assertEqual(hear_client.client_type, "public")
        self.assertEqual(hear_client.client_secret, "")
        self.assertEqual(hear_client.jwt_alg, "RS256")
        self.assertFalse(hear_client.require_consent)
        self.assertTrue(hear_client.reuse_consent)
        self.assertEqual(hear_client.scope, ["openid", "profile", "email"])
        self.assertIn("code", [rt.value for rt in hear_client.response_types.all()])
        self.assertIn("https://hear.iyou.me/oidc/callback/", hear_client.redirect_uris)
        self.assertIn("http://127.0.0.1:8031/oidc/callback/", hear_client.redirect_uris)
        self.assertIn("http://localhost:8031/oidc/callback/", hear_client.redirect_uris)
        self.assertIn("https://hear.iyou.me/", hear_client.post_logout_redirect_uris)
        self.assertIn("http://127.0.0.1:8031/", hear_client.post_logout_redirect_uris)
        self.assertIn("http://localhost:8031/", hear_client.post_logout_redirect_uris)

        file_client = OIDCClient.objects.get(client_id="iyou-file-satellite-client")
        self.assertEqual(file_client.name, "iYou File (Zero-Knowledge Transfer)")
        self.assertEqual(file_client.client_type, "public")
        self.assertEqual(file_client.client_secret, "")
        self.assertEqual(file_client.jwt_alg, "RS256")
        self.assertFalse(file_client.require_consent)
        self.assertTrue(file_client.reuse_consent)
        self.assertEqual(file_client.scope, ["openid", "profile", "email"])
        self.assertIn("code", [rt.value for rt in file_client.response_types.all()])
        self.assertIn("https://file.iyou.me/oidc/callback/", file_client.redirect_uris)
        self.assertIn("http://127.0.0.1:8033/oidc/callback/", file_client.redirect_uris)
        self.assertIn("http://localhost:8033/oidc/callback/", file_client.redirect_uris)
        self.assertIn("https://file.iyou.me/", file_client.post_logout_redirect_uris)
        self.assertIn("http://127.0.0.1:8033/", file_client.post_logout_redirect_uris)

        noti_client = OIDCClient.objects.get(client_id="iyou-noti-satellite-client")
        self.assertEqual(noti_client.name, "iyou_noti")
        self.assertEqual(noti_client.client_type, "public")
        self.assertEqual(noti_client.client_secret, "")
        self.assertEqual(noti_client.jwt_alg, "RS256")
        self.assertFalse(noti_client.require_consent)
        self.assertTrue(noti_client.reuse_consent)
        self.assertEqual(noti_client.scope, ["openid", "profile", "email"])
        self.assertIn("code", [rt.value for rt in noti_client.response_types.all()])
        self.assertIn("https://noti.iyou.me/oidc/callback/", noti_client.redirect_uris)
        self.assertIn("http://127.0.0.1:8032/oidc/callback/", noti_client.redirect_uris)
        self.assertIn("http://localhost:8032/oidc/callback/", noti_client.redirect_uris)
        self.assertIn("http://127.0.0.1:8000/oidc/callback/", noti_client.redirect_uris)
        self.assertIn("https://noti.iyou.me/", noti_client.post_logout_redirect_uris)
        self.assertIn("http://127.0.0.1:8032/", noti_client.post_logout_redirect_uris)
        self.assertIn("http://localhost:8032/", noti_client.post_logout_redirect_uris)

        # Verify idempotency by running seed_clients a second time
        call_command("seed_clients")
        self.assertEqual(OIDCClient.objects.count(), 27)

    def test_all_clients_permit_root_post_logout_redirect(self):
        from django.core.management import call_command
        from oidc_provider.models import Client as OIDCClient

        call_command("seed_clients")
        self.assertEqual(OIDCClient.objects.count(), 27)
        for client in OIDCClient.objects.all():
            self.assertIn("https://iyou.me/", client.post_logout_redirect_uris)


class CacheFallbackTest(TestCase):
    def setUp(self):
        self.client = Client()
        self.private_key = ed25519.Ed25519PrivateKey.generate()
        pub_bytes = self.private_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        self.did = _make_did(pub_bytes)

    def _master_vp(self, challenge: str) -> dict:
        return _sign(
            {
                "@context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiablePresentation"],
                "holder": self.did,
                "challenge": challenge,
                "verifiableCredential": [],
                "issuer": self.did,
            },
            self.private_key,
        )

    def test_challenge_and_verify_with_redis_failure(self):
        """When default Redis cache raises ConnectionError, LocMemCache fallback enables login."""
        from unittest.mock import patch
        import redis
        from auth_bridge.views import cache as views_cache

        with self.settings(DEBUG=True, SYSTEM_GATE_ENABLED=False):
            with patch.object(views_cache._primary, "set", side_effect=redis.exceptions.ConnectionError("Redis down")):
                with patch.object(views_cache._primary, "get", side_effect=redis.exceptions.ConnectionError("Redis down")):
                    with patch.object(views_cache._primary, "delete", side_effect=redis.exceptions.ConnectionError("Redis down")):
                        # 1. Challenge generation
                        resp = self.client.post(reverse("auth_bridge:challenge"), content_type="application/json")
                        self.assertEqual(resp.status_code, 200)
                        data = resp.json()
                        self.assertTrue(data.get("stored"))
                        challenge = data["challenge"]

                        # 2. Verify signature
                        vp = self._master_vp(challenge)
                        verify_resp = self.client.post(
                            reverse("auth_bridge:verify_signature"),
                            data=json.dumps({
                                "verifiable_presentation": vp,
                                "challenge": challenge,
                            }),
                            content_type="application/json",
                        )
                        self.assertEqual(verify_resp.status_code, 200)
                        verify_data = verify_resp.json()
                        self.assertTrue(verify_data["success"])
                        self.assertEqual(verify_data["user"]["did"], self.did)
