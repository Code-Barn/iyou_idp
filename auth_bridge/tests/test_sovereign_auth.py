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

import json
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

import base58
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from oidc_provider.models import Client as OIDCClient
from oidc_provider.models import ResponseType
from oidc_provider.models import RSAKey as OIDCRSAKey

from auth_bridge.models import User
from auth_bridge.oidc import (
    CustomScopeClaims,
    custom_id_token_claims,
    custom_idtoken_processing_hook,
    custom_userinfo_claims,
)
from auth_bridge.resilient_cache import cache
from auth_bridge.views import _build_oidc_redirect


def _make_did(pub_bytes: bytes) -> str:
    multicodec = bytes([0xed, 0x01]) + pub_bytes
    return f"did:key:z{base58.b58encode(multicodec).decode('ascii')}"


def _sign(obj: dict[str, Any], private_key: ed25519.Ed25519PrivateKey) -> dict[str, Any]:
    payload = {k: v for k, v in obj.items() if k != "proof"}
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sig = private_key.sign(raw)
    return {
        **obj,
        "proof": {
            "type": "Ed25519Signature2020",
            "created": "2026-10-02T00:00:00Z",
            "verificationMethod": f"{obj['holder']}#keys-1",
            "proofPurpose": "authentication",
            "signatureValue": sig.hex(),
        },
    }


@override_settings(SYSTEM_GATE_ENABLED=False)
class SovereignAuthDecouplingTest(TestCase):
    def setUp(self) -> None:
        cache.clear()
        self.client = Client()
        self.private_key = ed25519.Ed25519PrivateKey.generate()
        pub_bytes = self.private_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        self.sovereign_did = _make_did(pub_bytes)

        rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = rsa_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        OIDCRSAKey.objects.create(key=pem.decode())

        self.oidc_client = OIDCClient.objects.create(
            name="Satellite Client",
            client_type="public",
            client_id="satellite-client-123",
            jwt_alg="RS256",
            _redirect_uris="https://satellite.iyou.me/callback/\n",
            _scope="openid profile",
            require_consent=False,
            reuse_consent=True,
        )
        self.oidc_client.response_types.add(ResponseType.objects.get(value="code"))

        self.sovereign_user = User.objects.create(
            custodial_did=self.sovereign_did,
            email="sovereign@iyou.me",
            is_sovereign=True,
            account_tier="sovereign",
            email_verified=True,
            show_legal_disclaimer=False,
            is_active=True,
        )
        self.sovereign_user.set_unusable_password()
        self.sovereign_user.save()

    def test_sovereign_tier3_websocket_oidc_issuance(self) -> None:
        resp = self.client.post(reverse("auth_bridge:challenge"), content_type="application/json")
        self.assertEqual(resp.status_code, 200)
        challenge = resp.json()["challenge"]

        vp = _sign(
            {
                "@context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiablePresentation"],
                "holder": self.sovereign_did,
                "challenge": challenge,
                "verifiableCredential": [],
                "issuer": self.sovereign_did,
            },
            self.private_key,
        )

        authorize_next = (
            f"/openid/authorize/"
            f"?client_id={self.oidc_client.client_id}"
            f"&response_type=code"
            f"&redirect_uri=https://satellite.iyou.me/callback/"
            f"&scope=openid+profile"
            f"&state=sovereign-state-123"
            f"&code_challenge=E9Melhoa2OwvFrGMTJguCH5rtx64KA1iLyEUXVS7tkU"
            f"&code_challenge_method=S256"
        )

        verify_resp = self.client.post(
            reverse("auth_bridge:verify_signature"),
            data=json.dumps({
                "verifiable_presentation": vp,
                "challenge": challenge,
                "next_url": authorize_next,
            }),
            content_type="application/json",
        )
        self.assertEqual(verify_resp.status_code, 200)
        verify_data = verify_resp.json()
        self.assertTrue(verify_data["success"])
        self.assertEqual(self.client.session.get("auth_method"), "did:websocket")

        redirect_url = verify_data["redirect_url"]
        if "code=" in redirect_url:
            self.assertIn("https://satellite.iyou.me/callback/", redirect_url)
            self.assertIn("code=", redirect_url)
            self.assertIn("state=sovereign-state-123", redirect_url)
        else:
            auth_resp = self.client.get(redirect_url)
            self.assertEqual(auth_resp.status_code, 302)
            location = auth_resp["Location"]
            self.assertTrue(location.startswith("https://satellite.iyou.me/callback/"))
            self.assertIn("code=", location)
            self.assertIn("state=sovereign-state-123", location)

    def test_sovereign_tier2_mobile_qr_oidc_issuance(self) -> None:
        challenge_id = "test-mobile-challenge-456"
        authorize_next = (
            f"/openid/authorize/"
            f"?client_id={self.oidc_client.client_id}"
            f"&response_type=code"
            f"&redirect_uri=https://satellite.iyou.me/callback/"
            f"&scope=openid+profile"
            f"&state=qr-state-789"
            f"&code_challenge=E9Melhoa2OwvFrGMTJguCH5rtx64KA1iLyEUXVS7tkU"
            f"&code_challenge_method=S256"
        )
        cache.set(
            challenge_id,
            json.dumps({
                "status": "solved",
                "did": self.sovereign_did,
                "next_url": authorize_next,
            }),
            300,
        )

        status_url = reverse("auth_bridge:challenge_status", kwargs={"challenge_id": challenge_id})
        status_resp = self.client.get(status_url)
        self.assertEqual(status_resp.status_code, 200)
        status_data = status_resp.json()
        self.assertTrue(status_data["solved"])
        self.assertEqual(self.client.session.get("auth_method"), "did:oob_qr")

        redirect_url = status_data["redirect_url"]
        if "code=" in redirect_url:
            self.assertIn("https://satellite.iyou.me/callback/", redirect_url)
            self.assertIn("code=", redirect_url)
            self.assertIn("state=qr-state-789", redirect_url)
        else:
            auth_resp = self.client.get(redirect_url)
            self.assertEqual(auth_resp.status_code, 302)
            location = auth_resp["Location"]
            self.assertTrue(location.startswith("https://satellite.iyou.me/callback/"))
            self.assertIn("code=", location)
            self.assertIn("state=qr-state-789", location)

    def test_sovereign_claims_and_amr_instrumentation(self) -> None:
        class DummyRequest:
            def __init__(self, session_data: dict[str, Any]) -> None:
                self.session = session_data

        req_ws = DummyRequest({"auth_method": "did:websocket"})
        userinfo_ws = custom_userinfo_claims({}, self.sovereign_user, request=req_ws)
        self.assertEqual(userinfo_ws["sub"], self.sovereign_did)
        self.assertEqual(userinfo_ws["did"], self.sovereign_did)
        self.assertEqual(userinfo_ws["account_tier"], "sovereign")
        self.assertTrue(userinfo_ws["email_verified"])
        self.assertEqual(userinfo_ws["amr"], ["did:websocket"])

        id_token_ws = custom_id_token_claims({}, self.sovereign_user, request=req_ws)
        self.assertEqual(id_token_ws["sub"], self.sovereign_did)
        self.assertEqual(id_token_ws["account_tier"], "sovereign")
        self.assertTrue(id_token_ws["email_verified"])
        self.assertEqual(id_token_ws["amr"], ["did:websocket"])

        hook_result = custom_idtoken_processing_hook({}, user=self.sovereign_user, request=req_ws)
        self.assertEqual(hook_result["amr"], ["did:websocket"])
        self.assertEqual(hook_result["account_tier"], "sovereign")

        req_qr = DummyRequest({"auth_method": "did:oob_qr"})
        userinfo_qr = custom_userinfo_claims({}, self.sovereign_user, request=req_qr)
        self.assertEqual(userinfo_qr["amr"], ["did:oob_qr"])
        self.assertEqual(userinfo_qr["account_tier"], "sovereign")

        id_token_qr = custom_id_token_claims({}, self.sovereign_user, request=req_qr)
        self.assertEqual(id_token_qr["amr"], ["did:oob_qr"])

        token_mock = type("TokenMock", (), {"user": self.sovereign_user, "scope": ["openid", "profile"], "client": self.oidc_client})()
        scope_claims = CustomScopeClaims(token_mock)
        scope_claims.create_response_dic()
        profile_claims = scope_claims.scope_profile()
        self.assertEqual(profile_claims["account_tier"], "sovereign")
        self.assertEqual(profile_claims["did"], self.sovereign_did)

    def test_legacy_password_session_blocked_from_front_channel(self) -> None:
        self.client.force_login(self.sovereign_user)
        session = self.client.session
        session["auth_method"] = "password"
        session.save()

        auth_url = (
            f"/openid/authorize/"
            f"?client_id={self.oidc_client.client_id}"
            f"&response_type=code"
            f"&redirect_uri=https://satellite.iyou.me/callback/"
            f"&scope=openid+profile"
            f"&state=pwd-state"
        )
        resp = self.client.get(auth_url)
        self.assertEqual(resp.status_code, 403)
        data = resp.json()
        self.assertEqual(data["error"], "access_denied")
        self.assertIn("Legacy password or unverified authentication", data["error_description"])

    def test_unverified_session_blocked_from_front_channel(self) -> None:
        self.client.force_login(self.sovereign_user)
        session = self.client.session
        session["auth_method"] = "unverified"
        session.save()

        auth_url = (
            f"/openid/authorize/"
            f"?client_id={self.oidc_client.client_id}"
            f"&response_type=code"
            f"&redirect_uri=https://satellite.iyou.me/callback/"
            f"&scope=openid+profile"
            f"&state=unverified-state"
        )
        resp = self.client.get(auth_url)
        self.assertEqual(resp.status_code, 403)
        data = resp.json()
        self.assertEqual(data["error"], "access_denied")
        self.assertIn("Legacy password or unverified authentication", data["error_description"])


@override_settings(SYSTEM_GATE_ENABLED=False, BETA_INVITE_KEYS=["fresh-sovereign-invite"])
class FreshDidKeySovereignProvisioningTest(TestCase):
    def setUp(self) -> None:
        cache.clear()
        self.client = Client()
        self.private_key = ed25519.Ed25519PrivateKey.generate()
        self.did = _make_did(
            self.private_key.public_key().public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
        )

    def _root_auth_vp(self, challenge: str) -> dict[str, Any]:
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

    def test_verify_signature_provisions_fresh_did_key_as_sovereign(self) -> None:
        challenge_resp = self.client.post(reverse("auth_bridge:challenge"), content_type="application/json")
        challenge = challenge_resp.json()["challenge"]
        verify_resp = self.client.post(
            reverse("auth_bridge:verify_signature"),
            data=json.dumps({
                "verifiable_presentation": self._root_auth_vp(challenge),
                "challenge": challenge,
            }),
            content_type="application/json",
        )
        self.assertEqual(verify_resp.status_code, 200)
        self.assertTrue(verify_resp.json()["success"])

        user = User.objects.get(custodial_did=self.did)
        self.assertEqual(user.account_tier, "sovereign")
        self.assertTrue(user.is_sovereign)
        self.assertIsNone(user.email)

    def test_check_challenge_status_provisions_fresh_did_key_as_sovereign(self) -> None:
        challenge_id = "fresh-sovereign-mobile-challenge"
        cache.set(
            challenge_id,
            json.dumps({"status": "solved", "did": self.did, "next_url": ""}),
            300,
        )
        status_resp = self.client.get(
            reverse("auth_bridge:challenge_status", kwargs={"challenge_id": challenge_id})
        )
        self.assertEqual(status_resp.status_code, 200)
        self.assertTrue(status_resp.json()["solved"])

        user = User.objects.get(custodial_did=self.did)
        self.assertEqual(user.account_tier, "sovereign")
        self.assertTrue(user.is_sovereign)
        self.assertIsNone(user.email)

    def test_redeem_beta_invite_provisions_fresh_did_key_as_sovereign(self) -> None:
        session = self.client.session
        session["verified_pending_did"] = self.did
        session.save()

        response = self.client.post(
            reverse("auth_bridge:gate_redeem"),
            {"invite_key": "fresh-sovereign-invite"},
        )
        self.assertIn(response.status_code, (302, 200))

        user = User.objects.get(custodial_did=self.did)
        self.assertEqual(user.account_tier, "sovereign")
        self.assertTrue(user.is_sovereign)
        self.assertIsNone(user.email)

    def test_fresh_did_key_login_emits_sovereign_account_tier_claims(self) -> None:
        challenge_id = "fresh-sovereign-claims-challenge"
        cache.set(
            challenge_id,
            json.dumps({"status": "solved", "did": self.did, "next_url": ""}),
            300,
        )
        self.client.get(reverse("auth_bridge:challenge_status", kwargs={"challenge_id": challenge_id}))
        user = User.objects.get(custodial_did=self.did)

        class DummyRequest:
            def __init__(self, session_data: dict[str, Any]) -> None:
                self.session = session_data

        request = DummyRequest({"auth_method": "did:oob_qr"})
        userinfo = custom_userinfo_claims({}, user, request=request)
        id_token = custom_id_token_claims({}, user, request=request)
        self.assertEqual(userinfo["account_tier"], "sovereign")
        self.assertEqual(id_token["account_tier"], "sovereign")


@override_settings(SYSTEM_GATE_ENABLED=False)
class PromptNoneAuthorizeTest(TestCase):
    def setUp(self) -> None:
        cache.clear()
        self.client = Client()
        rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = rsa_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        OIDCRSAKey.objects.create(key=pem.decode())

        self.oidc_client = OIDCClient.objects.create(
            name="Prompt None Client",
            client_type="public",
            client_id="prompt-none-client",
            jwt_alg="RS256",
            _redirect_uris="https://satellite.iyou.me/callback/\n",
            _scope="openid profile",
            require_consent=False,
            reuse_consent=True,
        )
        self.oidc_client.response_types.add(ResponseType.objects.get(value="code"))

        self.user = User.objects.create(
            custodial_did="did:key:zPromptNoneTestUser",
            email="prompt_none@iyou.me",
            is_sovereign=True,
            account_tier="sovereign",
            show_legal_disclaimer=False,
            is_active=True,
        )

    def _authorize_url(self, **overrides: Any) -> str:
        params = {
            "client_id": "prompt-none-client",
            "response_type": "code",
            "redirect_uri": "https://satellite.iyou.me/callback/",
            "scope": "openid profile",
            "state": "none-state-123",
            "prompt": "none",
            "code_challenge": "E9Melhoa2OwvFrGMTJguCH5rtx64KA1iLyEUXVS7tkU",
            "code_challenge_method": "S256",
        }
        params.update(overrides)
        return "/openid/authorize/?" + urlencode(params)

    def _login(self, auth_method: str = "did:websocket", show_legal_disclaimer: bool = False) -> None:
        self.user.show_legal_disclaimer = show_legal_disclaimer
        self.user.save(update_fields=["show_legal_disclaimer"])
        self.client.force_login(self.user)
        session = self.client.session
        session["auth_method"] = auth_method
        session.save()

    def test_unauthenticated_prompt_none_returns_login_required(self) -> None:
        response = self.client.get(self._authorize_url())
        self.assertEqual(response.status_code, 302)
        location = response["Location"]
        self.assertTrue(location.startswith("https://satellite.iyou.me/callback/?"))
        self.assertIn("error=login_required", location)
        self.assertIn("state=none-state-123", location)

    def test_disclaimer_gate_prompt_none_returns_interaction_required(self) -> None:
        self._login(show_legal_disclaimer=True)
        response = self.client.get(self._authorize_url())
        self.assertEqual(response.status_code, 302)
        location = response["Location"]
        self.assertIn("error=interaction_required", location)
        self.assertIn("state=none-state-123", location)
        self.assertNotIn("post_disclaimer_redirect", self.client.session)

    def test_unverified_session_prompt_none_returns_interaction_required(self) -> None:
        self._login(auth_method="unverified")
        response = self.client.get(self._authorize_url())
        self.assertIn("error=interaction_required", response["Location"])
        self.assertIn("state=none-state-123", response["Location"])

    @override_settings(SYSTEM_GATE_ENABLED=True)
    def test_airlock_blocked_prompt_none_returns_interaction_required(self) -> None:
        self._login()
        response = self.client.get(self._authorize_url())
        self.assertIn("error=interaction_required", response["Location"])
        self.assertIn("state=none-state-123", response["Location"])

    def test_prompt_none_combined_with_login_returns_invalid_request(self) -> None:
        self._login()
        response = self.client.get(self._authorize_url(prompt="none login"))
        self.assertEqual(response.status_code, 302)
        location = response["Location"]
        self.assertTrue(location.startswith("https://satellite.iyou.me/callback/?"))
        self.assertIn("error=invalid_request", location)
        self.assertIn("state=none-state-123", location)

    def test_prompt_none_combined_with_consent_returns_invalid_request(self) -> None:
        self._login()
        response = self.client.get(self._authorize_url(prompt="none consent"))
        self.assertEqual(response.status_code, 302)
        location = response["Location"]
        self.assertTrue(location.startswith("https://satellite.iyou.me/callback/?"))
        self.assertIn("error=invalid_request", location)
        self.assertIn("state=none-state-123", location)

    def test_clean_sovereign_session_mints_code(self) -> None:
        self._login()
        response = self.client.get(self._authorize_url())
        self.assertEqual(response.status_code, 302)
        location = response["Location"]
        self.assertTrue(location.startswith("https://satellite.iyou.me/callback/?"))
        self.assertIn("code=", location)
        self.assertIn("state=none-state-123", location)
        self.assertNotIn("error=", location)

    def test_passkey_session_mints_code_for_sovereign_user(self) -> None:
        self._login(auth_method="webauthn:passkey")
        response = self.client.get(self._authorize_url())
        self.assertEqual(response.status_code, 302)
        location = response["Location"]
        self.assertTrue(location.startswith("https://satellite.iyou.me/callback/?"))
        self.assertIn("code=", location)
        self.assertNotIn("error=", location)

    def test_sec001_rejection_by_default_even_with_debug(self) -> None:
        challenge = "sec001-sovereign-test-nonce"
        cache.set(challenge, json.dumps({"challenge": challenge, "status": "pending"}), timeout=300)
        priv = ed25519.Ed25519PrivateKey.generate()
        pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        did = _make_did(pub)
        tampered_vp = _sign(
            {
                "@context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiablePresentation"],
                "holder": did,
                "challenge": challenge,
                "verifiableCredential": [],
                "issuer": did,
            },
            priv,
        )
        tampered_vp["proof"]["signatureValue"] = "00" * 64

        with self.settings(DEBUG=True, IDP_ALLOW_EMERGENCY_BYPASS=False):
            resp = self.client.post(
                reverse("auth_bridge:verify_signature"),
                data=json.dumps({"verifiable_presentation": tampered_vp, "challenge": challenge}),
                content_type="application/json",
            )
            self.assertEqual(resp.status_code, 401)
            self.assertEqual(resp.json().get("error"), "Invalid cryptographic signature.")

        with self.settings(DEBUG=True, IDP_ALLOW_EMERGENCY_BYPASS=True, SYSTEM_GATE_ENABLED=False):
            resp = self.client.post(
                reverse("auth_bridge:verify_signature"),
                data=json.dumps({"verifiable_presentation": tampered_vp, "challenge": challenge}),
                content_type="application/json",
            )
            self.assertEqual(resp.status_code, 200)
            self.assertTrue(resp.json().get("success"))


class PromptLoginTests(TestCase):
    def setUp(self) -> None:
        self.client = Client()
        self.oidc_client = OIDCClient.objects.create(
            name="Prompt Login Client",
            client_type="public",
            client_id="prompt-login-client",
            jwt_alg="RS256",
            _redirect_uris="https://satellite.iyou.me/callback/\n",
            _scope="openid profile",
            require_consent=False,
            reuse_consent=True,
        )
        self.oidc_client.response_types.add(ResponseType.objects.get(value="code"))

        self.user = User.objects.create(
            custodial_did="did:key:zPromptLoginTestUser",
            email="prompt_login@iyou.me",
            is_sovereign=True,
            account_tier="sovereign",
            show_legal_disclaimer=False,
            is_active=True,
        )

    def _authorize_url(self, **overrides: Any) -> str:
        params = {
            "client_id": "prompt-login-client",
            "response_type": "code",
            "redirect_uri": "https://satellite.iyou.me/callback/",
            "scope": "openid profile",
            "state": "login-state-456",
            "prompt": "login",
            "code_challenge": "E9Melhoa2OwvFrGMTJguCH5rtx64KA1iLyEUXVS7tkU",
            "code_challenge_method": "S256",
        }
        params.update(overrides)
        return "/openid/authorize/?" + urlencode(params)

    def test_authenticated_user_with_prompt_login_is_logged_out_and_redirected(self) -> None:
        self.client.force_login(self.user)
        self.assertIn("_auth_user_id", self.client.session)

        response = self.client.get(self._authorize_url())
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response["Location"].startswith("/auth/login/?"))

        query_params = parse_qs(urlparse(response["Location"]).query)
        self.assertIn("next", query_params)
        next_url = query_params["next"][0]
        next_parsed = urlparse(next_url)
        next_qs = parse_qs(next_parsed.query)

        self.assertNotIn("prompt", next_qs)
        self.assertEqual(next_qs["client_id"], ["prompt-login-client"])
        self.assertEqual(next_qs["state"], ["login-state-456"])
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_unauthenticated_user_with_prompt_login_redirects_to_login(self) -> None:
        response = self.client.get(self._authorize_url())
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response["Location"].startswith("/auth/login/?"))

        query_params = parse_qs(urlparse(response["Location"]).query)
        self.assertIn("next", query_params)
        next_qs = parse_qs(urlparse(query_params["next"][0]).query)
        self.assertNotIn("prompt", next_qs)

    def test_login_page_view_strips_prompt_login_and_forces_logout(self) -> None:
        self.client.force_login(self.user)
        self.assertIn("_auth_user_id", self.client.session)

        authorize_with_login = self._authorize_url()
        login_page_url = reverse("auth_bridge:login") + "?" + urlencode({"next": authorize_with_login})

        response = self.client.get(login_page_url)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertIn("next_url", response.context)
        next_qs = parse_qs(urlparse(response.context["next_url"]).query)
        self.assertNotIn("prompt", next_qs)
        self.assertEqual(next_qs["client_id"], ["prompt-login-client"])


class SEC008AuthorizeHardeningTests(TestCase):
    def setUp(self) -> None:
        self.client = Client()
        rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = rsa_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        OIDCRSAKey.objects.create(key=pem.decode())

        code_type, _ = ResponseType.objects.get_or_create(value="code")
        self.public_client = OIDCClient.objects.create(
            name="Public Test Client",
            client_type="public",
            client_id="sec008-public-client",
            jwt_alg="RS256",
            _redirect_uris="https://satellite.iyou.me/callback/\n",
            _scope="openid profile",
            require_consent=False,
            reuse_consent=True,
        )
        self.public_client.response_types.add(code_type)

        self.user = User.objects.create(
            custodial_did="did:key:zSEC008TestUser",
            email="sec008@iyou.me",
            is_sovereign=True,
            account_tier="sovereign",
            show_legal_disclaimer=False,
            is_active=True,
        )

    def test_authorize_response_includes_anti_leakage_headers(self) -> None:
        params = {
            "client_id": self.public_client.client_id,
            "response_type": "code",
            "redirect_uri": "https://satellite.iyou.me/callback/",
            "scope": "openid profile",
            "state": "sec008-state-1",
            "code_challenge": "E9Melhoa2OwvFrGMTJguCH5rtx64KA1iLyEUXVS7tkU",
            "code_challenge_method": "S256",
        }
        response = self.client.get("/openid/authorize/?" + urlencode(params))
        self.assertEqual(response["Referrer-Policy"], "no-referrer")
        self.assertEqual(response["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", response["Content-Security-Policy"])
        self.assertIn("no-store", response["Cache-Control"])
        self.assertEqual(response["Pragma"], "no-cache")

    def test_authorize_response_without_trailing_slash_includes_anti_leakage_headers(self) -> None:
        params = {
            "client_id": self.public_client.client_id,
            "response_type": "code",
            "redirect_uri": "https://satellite.iyou.me/callback/",
            "scope": "openid profile",
            "state": "sec008-state-2",
            "code_challenge": "E9Melhoa2OwvFrGMTJguCH5rtx64KA1iLyEUXVS7tkU",
            "code_challenge_method": "S256",
        }
        response = self.client.get("/openid/authorize?" + urlencode(params))
        self.assertEqual(response["Referrer-Policy"], "no-referrer")
        self.assertEqual(response["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", response["Content-Security-Policy"])
        self.assertIn("no-store", response["Cache-Control"])
        self.assertEqual(response["Pragma"], "no-cache")

    def test_login_page_response_includes_anti_leakage_headers(self) -> None:
        response = self.client.get(reverse("auth_bridge:login"))
        self.assertEqual(response["Referrer-Policy"], "no-referrer")
        self.assertEqual(response["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", response["Content-Security-Policy"])
        self.assertIn("no-store", response["Cache-Control"])
        self.assertEqual(response["Pragma"], "no-cache")

    def test_public_client_missing_code_challenge_rejected(self) -> None:
        params = {
            "client_id": self.public_client.client_id,
            "response_type": "code",
            "redirect_uri": "https://satellite.iyou.me/callback/",
            "scope": "openid profile",
            "state": "state-missing-challenge",
        }
        response = self.client.get("/openid/authorize/?" + urlencode(params))
        self.assertEqual(response.status_code, 302)
        location = response["Location"]
        self.assertTrue(location.startswith("https://satellite.iyou.me/callback/"))
        self.assertIn("error=invalid_request", location)
        self.assertIn("state=state-missing-challenge", location)
        self.assertEqual(response["Referrer-Policy"], "no-referrer")
        self.assertEqual(response["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", response["Content-Security-Policy"])
        self.assertIn("no-store", response["Cache-Control"])

    def test_public_client_plain_code_challenge_method_rejected(self) -> None:
        params = {
            "client_id": self.public_client.client_id,
            "response_type": "code",
            "redirect_uri": "https://satellite.iyou.me/callback/",
            "scope": "openid profile",
            "state": "state-plain-method",
            "code_challenge": "plain-challenge-value",
            "code_challenge_method": "plain",
        }
        response = self.client.get("/openid/authorize/?" + urlencode(params))
        self.assertEqual(response.status_code, 302)
        location = response["Location"]
        self.assertTrue(location.startswith("https://satellite.iyou.me/callback/"))
        self.assertIn("error=invalid_request", location)
        self.assertIn("state=state-plain-method", location)
        self.assertEqual(response["Referrer-Policy"], "no-referrer")
        self.assertEqual(response["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", response["Content-Security-Policy"])
        self.assertIn("no-store", response["Cache-Control"])

    def test_build_oidc_redirect_rejects_missing_or_plain_pkce_for_public_client(self) -> None:
        self.client.force_login(self.user)
        missing_pkce_url = (
            f"/openid/authorize/?client_id={self.public_client.client_id}"
            f"&response_type=code&redirect_uri=https://satellite.iyou.me/callback/"
            f"&state=build-missing-state"
        )
        redirect_missing = _build_oidc_redirect(missing_pkce_url, self.user)
        self.assertIsNotNone(redirect_missing)
        self.assertTrue(redirect_missing.startswith("https://satellite.iyou.me/callback/"))
        self.assertIn("error=invalid_request", redirect_missing)
        self.assertIn("state=build-missing-state", redirect_missing)

        plain_pkce_url = (
            f"/openid/authorize/?client_id={self.public_client.client_id}"
            f"&response_type=code&redirect_uri=https://satellite.iyou.me/callback/"
            f"&state=build-plain-state&code_challenge=plainval&code_challenge_method=plain"
        )
        redirect_plain = _build_oidc_redirect(plain_pkce_url, self.user)
        self.assertIsNotNone(redirect_plain)
        self.assertTrue(redirect_plain.startswith("https://satellite.iyou.me/callback/"))
        self.assertIn("error=invalid_request", redirect_plain)
        self.assertIn("state=build-plain-state", redirect_plain)

    def test_landing_page_includes_canonical_sec008_headers(self) -> None:
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Referrer-Policy"], "no-referrer")
        self.assertEqual(response["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", response["Content-Security-Policy"])
        self.assertEqual(response["Cache-Control"], "no-store, no-cache, must-revalidate, private")
        self.assertEqual(response["Pragma"], "no-cache")

    @override_settings(SYSTEM_GATE_ENABLED=False)
    def test_post_authorize_public_client_missing_or_plain_pkce_rejected(self) -> None:
        consent_client = OIDCClient.objects.create(
            name="Consent Public Client",
            client_type="public",
            client_id="sec008-consent-public",
            jwt_alg="RS256",
            _redirect_uris="https://satellite.iyou.me/callback/\n",
            _scope="openid profile",
            require_consent=True,
            reuse_consent=False,
        )
        consent_client.response_types.add(ResponseType.objects.get(value="code"))
        self.client.force_login(self.user)

        resp_missing = self.client.post(
            "/openid/authorize/",
            data={
                "client_id": consent_client.client_id,
                "response_type": "code",
                "redirect_uri": "https://satellite.iyou.me/callback/",
                "scope": "openid profile",
                "state": "post-missing-pkce",
                "allow": "Accept",
            },
        )
        self.assertEqual(resp_missing.status_code, 302)
        self.assertIn("error=invalid_request", resp_missing["Location"])
        self.assertIn("state=post-missing-pkce", resp_missing["Location"])
        self.assertEqual(resp_missing["Referrer-Policy"], "no-referrer")

        resp_plain = self.client.post(
            "/openid/authorize/",
            data={
                "client_id": consent_client.client_id,
                "response_type": "code",
                "redirect_uri": "https://satellite.iyou.me/callback/",
                "scope": "openid profile",
                "state": "post-plain-pkce",
                "code_challenge": "a" * 43,
                "code_challenge_method": "plain",
                "allow": "Accept",
            },
        )
        self.assertEqual(resp_plain.status_code, 302)
        self.assertIn("error=invalid_request", resp_plain["Location"])
        self.assertIn("state=post-plain-pkce", resp_plain["Location"])

    def test_token_noslash_route_enforces_pkce(self) -> None:
        from oidc_provider.lib.utils.token import create_code
        from oidc_provider.models import Code

        code_obj = create_code(
            user=self.user,
            client=self.public_client,
            scope=["openid", "profile"],
            nonce="",
            is_authentication=True,
            code_challenge="E9Melhoa2OwvFrGMTJguCH5rtx64KA1iLyEUXVS7tkU",
            code_challenge_method="S256",
        )
        code_obj.save()

        resp = self.client.post(
            "/openid/token",
            data={
                "grant_type": "authorization_code",
                "code": code_obj.code,
                "redirect_uri": "https://satellite.iyou.me/callback/",
                "client_id": self.public_client.client_id,
                "code_verifier": "z" * 43,
            },
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["error"], "invalid_grant")
        self.assertEqual(resp["Cache-Control"], "no-store")
        self.assertEqual(resp["Pragma"], "no-cache")
        self.assertFalse(Code.objects.filter(pk=code_obj.pk).exists())

    def test_token_rejects_public_client_code_missing_code_challenge(self) -> None:
        from oidc_provider.lib.utils.token import create_code
        from oidc_provider.models import Code

        code_obj = create_code(
            user=self.user,
            client=self.public_client,
            scope=["openid", "profile"],
            nonce="",
            is_authentication=True,
            code_challenge="",
            code_challenge_method="",
        )
        code_obj.save()

        resp = self.client.post(
            "/openid/token/",
            data={
                "grant_type": "authorization_code",
                "code": code_obj.code,
                "redirect_uri": "https://satellite.iyou.me/callback/",
                "client_id": self.public_client.client_id,
            },
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["error"], "invalid_grant")
        self.assertEqual(resp["Cache-Control"], "no-store")
        self.assertEqual(resp["Pragma"], "no-cache")
        self.assertFalse(Code.objects.filter(pk=code_obj.pk).exists())

    def test_token_rejects_public_client_code_with_plain_method(self) -> None:
        from oidc_provider.lib.utils.token import create_code
        from oidc_provider.models import Code

        verifier = "p" * 43
        code_obj = create_code(
            user=self.user,
            client=self.public_client,
            scope=["openid", "profile"],
            nonce="",
            is_authentication=True,
            code_challenge=verifier,
            code_challenge_method="plain",
        )
        code_obj.save()

        resp = self.client.post(
            "/openid/token/",
            data={
                "grant_type": "authorization_code",
                "code": code_obj.code,
                "redirect_uri": "https://satellite.iyou.me/callback/",
                "client_id": self.public_client.client_id,
                "code_verifier": verifier,
            },
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["error"], "invalid_grant")
        self.assertEqual(resp["Cache-Control"], "no-store")
        self.assertFalse(Code.objects.filter(pk=code_obj.pk).exists())

    def test_token_rejects_omitted_code_verifier_for_public_client(self) -> None:
        from oidc_provider.lib.utils.token import create_code
        from oidc_provider.models import Code

        code_obj = create_code(
            user=self.user,
            client=self.public_client,
            scope=["openid", "profile"],
            nonce="",
            is_authentication=True,
            code_challenge="E9Melhoa2OwvFrGMTJguCH5rtx64KA1iLyEUXVS7tkU",
            code_challenge_method="S256",
        )
        code_obj.save()

        resp = self.client.post(
            "/openid/token/",
            data={
                "grant_type": "authorization_code",
                "code": code_obj.code,
                "redirect_uri": "https://satellite.iyou.me/callback/",
                "client_id": self.public_client.client_id,
            },
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["error"], "invalid_grant")
        self.assertEqual(resp["Cache-Control"], "no-store")
        self.assertFalse(Code.objects.filter(pk=code_obj.pk).exists())

    def test_token_rejects_non_ascii_code_verifier_with_400(self) -> None:
        from oidc_provider.lib.utils.token import create_code
        from oidc_provider.models import Code

        code_obj = create_code(
            user=self.user,
            client=self.public_client,
            scope=["openid", "profile"],
            nonce="",
            is_authentication=True,
            code_challenge="E9Melhoa2OwvFrGMTJguCH5rtx64KA1iLyEUXVS7tkU",
            code_challenge_method="S256",
        )
        code_obj.save()

        resp = self.client.post(
            "/openid/token/",
            data={
                "grant_type": "authorization_code",
                "code": code_obj.code,
                "redirect_uri": "https://satellite.iyou.me/callback/",
                "client_id": self.public_client.client_id,
                "code_verifier": "é" * 50,
            },
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["error"], "invalid_grant")
        self.assertEqual(resp["Cache-Control"], "no-store")
        self.assertFalse(Code.objects.filter(pk=code_obj.pk).exists())


@override_settings(SYSTEM_GATE_ENABLED=False)
class SEC003JCSParityTests(TestCase):
    def setUp(self) -> None:
        cache.clear()

    def test_jcs_formatting_utf8_utf16_sort_and_numbers(self) -> None:
        from auth_bridge.jcs import canonicalize_jcs

        payload = {
            "\uE000": "bmp_private_use",
            "\U00010000": "astral_plane",
            "name": "José 🚀 — 日本語",
            "whole": 1.0,
            "neg_zero": -0.0,
            "big_fixed": 1e20,
            "big_exp": 1e21,
            "small_fixed": 1e-6,
            "small_exp": 1e-7,
        }
        canonical = canonicalize_jcs(payload)
        self.assertIn('"name":"José 🚀 — 日本語"', canonical)
        self.assertNotIn("\\u00e9", canonical)
        self.assertIn('"whole":1', canonical)
        self.assertIn('"neg_zero":0', canonical)
        self.assertIn('"big_fixed":100000000000000000000', canonical)
        self.assertIn('"big_exp":1e+21', canonical)
        self.assertIn('"small_fixed":0.000001', canonical)
        self.assertIn('"small_exp":1e-7', canonical)
        self.assertLess(canonical.index('"\U00010000"'), canonical.index('"\uE000"'))

        with self.assertRaises(ValueError):
            canonicalize_jcs(float("nan"))
        with self.assertRaises(ValueError):
            canonicalize_jcs(float("inf"))

    def test_jcs_vp_without_issuer_and_non_ascii_matches_rust_desktop_and_mobile(self) -> None:
        from auth_bridge.jcs import canonicalize_jcs_bytes, canonicalize_signed_document
        from auth_bridge.views import _get_rust_verify_vp

        priv = ed25519.Ed25519PrivateKey.generate()
        pub_bytes = priv.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        holder_did = _make_did(pub_bytes)
        challenge = "jcs-parity-challenge-001"

        vp_body: dict[str, Any] = {
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            "type": ["VerifiablePresentation"],
            "holder": holder_did,
            "challenge": challenge,
            "verifiableCredential": [],
            "displayName": "José 🚀 — 日本語",
            "version": 1.0,
            "\uE000": "after_astral",
            "\U00010000": "before_bmp_pua",
        }
        sig_hex = priv.sign(canonicalize_jcs_bytes(vp_body)).hex()
        vp = dict(
            vp_body,
            proof={
                "type": "Ed25519Signature2020",
                "verificationMethod": f"{holder_did}#keys-1",
                "challenge": challenge,
                "proofValue": sig_hex,
            },
        )

        rust_verify_vp, _ = _get_rust_verify_vp()
        self.assertIsNotNone(rust_verify_vp)
        rust_res = json.loads(rust_verify_vp(canonicalize_signed_document(vp)))
        self.assertTrue(rust_res.get("valid"), rust_res)

        client = Client()
        cache.set(challenge, json.dumps({"status": "pending", "did": None}), timeout=300)
        desktop_resp = client.post(
            reverse("auth_bridge:verify_signature"),
            data=json.dumps({"verifiable_presentation": vp, "challenge": challenge}),
            content_type="application/json",
        )
        self.assertEqual(desktop_resp.status_code, 200)
        self.assertTrue(desktop_resp.json().get("success"))

        mobile_challenge = "jcs-parity-challenge-mobile-002"
        vp_body_mobile = dict(vp_body, challenge=mobile_challenge)
        vp_mobile = dict(
            vp_body_mobile,
            proof={
                "type": "Ed25519Signature2020",
                "verificationMethod": f"{holder_did}#keys-1",
                "challenge": mobile_challenge,
                "proofValue": priv.sign(canonicalize_jcs_bytes(vp_body_mobile)).hex(),
            },
        )
        cache.set(mobile_challenge, json.dumps({"status": "pending", "did": None}), timeout=300)
        mobile_resp = client.post(
            reverse("auth_bridge:mobile_verify"),
            data=json.dumps({"verifiable_presentation": vp_mobile, "challenge": mobile_challenge}),
            content_type="application/json",
        )
        self.assertEqual(mobile_resp.status_code, 200)
        self.assertTrue(mobile_resp.json().get("solved"))


class AuthorizePostGateParityTests(TestCase):
    def setUp(self) -> None:
        self.client = Client()
        code_type, _ = ResponseType.objects.get_or_create(value="code")
        self.oidc_client = OIDCClient.objects.create(
            name="Post Parity Public Client",
            client_type="public",
            client_id="post-parity-public-client",
            jwt_alg="RS256",
            _redirect_uris="https://satellite.iyou.me/callback/\n",
            _scope="openid profile",
            require_consent=True,
            reuse_consent=False,
        )
        self.oidc_client.response_types.add(code_type)

    def _base_post_data(self, **overrides: Any) -> dict[str, Any]:
        data: dict[str, Any] = {
            "client_id": self.oidc_client.client_id,
            "response_type": "code",
            "redirect_uri": "https://satellite.iyou.me/callback/",
            "scope": "openid profile",
            "state": "post-parity-state",
            "code_challenge": "E9Melhoa2OwvFrGMTJguCH5rtx64KA1iLyEUXVS7tkU",
            "code_challenge_method": "S256",
            "allow": "Accept",
        }
        data.update(overrides)
        return data

    def test_unauthenticated_post_redirects_to_login(self) -> None:
        resp = self.client.post("/openid/authorize/", data=self._base_post_data())
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp["Location"].startswith(reverse("auth_bridge:login")))

    def test_unauthenticated_post_prompt_none_redirects_login_required(self) -> None:
        resp = self.client.post("/openid/authorize/", data=self._base_post_data(prompt="none"))
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp["Location"].startswith("https://satellite.iyou.me/callback/"))
        self.assertIn("error=login_required", resp["Location"])
        self.assertIn("state=post-parity-state", resp["Location"])

    def test_post_prompt_none_conflict_redirects_invalid_request(self) -> None:
        resp = self.client.post("/openid/authorize/", data=self._base_post_data(prompt="none login"))
        self.assertEqual(resp.status_code, 302)
        self.assertIn("error=invalid_request", resp["Location"])

    @override_settings(SYSTEM_GATE_ENABLED=False)
    def test_post_prompt_login_forces_logout_and_redirects_to_login(self) -> None:
        user = User.objects.create(
            custodial_did="did:key:zPostPromptLoginUser",
            is_sovereign=True,
            account_tier="sovereign",
            show_legal_disclaimer=False,
        )
        self.client.force_login(user)
        resp = self.client.post("/openid/authorize/", data=self._base_post_data(prompt="login"))
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp["Location"].startswith(reverse("auth_bridge:login")))
        self.assertNotIn("_auth_user_id", self.client.session)

    @override_settings(SYSTEM_GATE_ENABLED=False)
    def test_post_blocks_sovereign_email_otp_and_legacy_password_sessions(self) -> None:
        sovereign_user = User.objects.create(
            custodial_did="did:key:zPostSovereignOtpBlocked",
            is_sovereign=True,
            account_tier="sovereign",
            show_legal_disclaimer=False,
        )
        self.client.force_login(sovereign_user)
        session = self.client.session
        session["auth_method"] = "otp:email"
        session.save()
        resp_otp = self.client.post("/openid/authorize/", data=self._base_post_data())
        self.assertEqual(resp_otp.status_code, 403)
        self.assertEqual(resp_otp.json()["error"], "access_denied")

        managed_user = User.objects.create(
            custodial_did="did:web:iyou.me:user:post-password-blocked",
            email="post_pwd@iyou.me",
            is_sovereign=False,
            account_tier="managed_free",
            show_legal_disclaimer=False,
            age_bracket="ADULT",
        )
        self.client.force_login(managed_user)
        session = self.client.session
        session["auth_method"] = "password"
        session.save()
        resp_pwd = self.client.post("/openid/authorize/", data=self._base_post_data())
        self.assertEqual(resp_pwd.status_code, 403)
        self.assertEqual(resp_pwd.json()["error"], "access_denied")

    @override_settings(SYSTEM_GATE_ENABLED=True, BETA_ACCESS_ALLOWLIST=[])
    def test_post_enforces_airlock_gate(self) -> None:
        gated_user = User.objects.create(
            custodial_did="did:key:zPostAirlockBlockedUser",
            is_sovereign=True,
            account_tier="sovereign",
            show_legal_disclaimer=False,
        )
        self.client.force_login(gated_user)
        resp = self.client.post("/openid/authorize/", data=self._base_post_data())
        self.assertEqual(resp.status_code, 403)

    @override_settings(SYSTEM_GATE_ENABLED=False)
    def test_post_enforces_gdpr_legal_disclaimer_and_age_gate(self) -> None:
        disclaimer_user = User.objects.create(
            custodial_did="did:key:zPostDisclaimerBlocked",
            is_sovereign=True,
            account_tier="sovereign",
            show_legal_disclaimer=True,
        )
        self.client.force_login(disclaimer_user)
        resp_disclaimer = self.client.post("/openid/authorize/", data=self._base_post_data())
        self.assertEqual(resp_disclaimer.status_code, 302)
        self.assertTrue(resp_disclaimer["Location"].startswith(reverse("auth_bridge:legal_disclaimer")))

        age_user = User.objects.create(
            custodial_did="did:web:iyou.me:user:post-age-blocked",
            email="post_age@iyou.me",
            is_sovereign=False,
            account_tier="managed_free",
            show_legal_disclaimer=False,
            age_bracket=None,
        )
        self.client.force_login(age_user)
        resp_age = self.client.post("/openid/authorize/", data=self._base_post_data())
        self.assertEqual(resp_age.status_code, 302)
        self.assertTrue(resp_age["Location"].startswith(reverse("auth_bridge:age_gate")))


