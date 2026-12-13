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

import base64
import hashlib
import json
from typing import Any
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlparse

import base58
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from oidc_provider.models import Client as OIDCClient, ResponseType

from auth_bridge.jcs import canonicalize_jcs_bytes
from auth_bridge.models import User
from auth_bridge.resilient_cache import cache
from auth_bridge.views import (
    _build_new_user_onboarding_url,
    _is_default_direct_landing,
    _resolve_post_auth_redirect,
)


def _make_did(pub_bytes: bytes) -> str:
    multicodec = bytes([0xED, 0x01]) + pub_bytes
    return f"did:key:z{base58.b58encode(multicodec).decode('ascii')}"


def _sign_vp(
    priv: ed25519.Ed25519PrivateKey,
    holder_did: str,
    challenge: str,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "type": ["VerifiablePresentation"],
        "holder": holder_did,
        "challenge": challenge,
        "verifiableCredential": [],
    }
    sig_hex = priv.sign(canonicalize_jcs_bytes(body)).hex()
    return dict(
        body,
        proof={
            "type": "Ed25519Signature2020",
            "verificationMethod": f"{holder_did}#keys-1",
            "challenge": challenge,
            "proofValue": sig_hex,
        },
    )


def _pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


@override_settings(
    SYSTEM_GATE_ENABLED=False,
    IDP_WUN_URL="https://wun.iyou.me",
    IYOU_LINK_BASE_URL="https://link.iyou.me",
)
class OnboardingRedirectTests(TestCase):
    def setUp(self) -> None:
        cache.clear()
        self.client = Client()
        code_type, _ = ResponseType.objects.get_or_create(value="code")
        self.oidc_client = OIDCClient.objects.create(
            name="Onboarding OIDC Test Client",
            client_type="public",
            client_id="onboarding-oidc-client",
            jwt_alg="RS256",
            _redirect_uris="https://satellite.iyou.me/callback/\n",
            _scope="openid profile email",
            require_consent=False,
            reuse_consent=True,
        )
        self.oidc_client.response_types.add(code_type)

    def _oidc_authorize_url(self, state: str = "oidc-state-001") -> str:
        params = {
            "client_id": self.oidc_client.client_id,
            "response_type": "code",
            "redirect_uri": "https://satellite.iyou.me/callback/",
            "scope": "openid profile",
            "state": state,
            "code_challenge": _pkce_challenge("verifier-onboarding-test-0001"),
            "code_challenge_method": "S256",
        }
        return f"/openid/authorize/?{urlencode(params)}"

    def _new_keypair(self) -> tuple[ed25519.Ed25519PrivateKey, str]:
        priv = ed25519.Ed25519PrivateKey.generate()
        pub_bytes = priv.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        return priv, _make_did(pub_bytes)

    def test_redirect_helpers_classify_default_and_explicit_targets(self) -> None:
        self.assertTrue(_is_default_direct_landing(""))
        self.assertTrue(_is_default_direct_landing("   "))
        self.assertTrue(_is_default_direct_landing("https://wun.iyou.me"))
        self.assertTrue(_is_default_direct_landing("https://wun.iyou.me/"))
        self.assertTrue(_is_default_direct_landing("https://wun.iyou.me/?map=open"))
        self.assertFalse(_is_default_direct_landing("/"))
        self.assertFalse(_is_default_direct_landing("/dashboard/"))
        self.assertFalse(_is_default_direct_landing("https://blog.iyou.me/posts"))
        self.assertFalse(_is_default_direct_landing(self._oidc_authorize_url()))

        expected = (
            "https://link.iyou.me/manager?"
            + urlencode({"onboarding": "1", "next": "https://wun.iyou.me/?map=open"})
        )
        self.assertEqual(_build_new_user_onboarding_url(), expected)

        with override_settings(IYOU_LINK_BASE_URL="http://127.0.0.1:8032"):
            local_url = _build_new_user_onboarding_url()
            self.assertTrue(local_url.startswith("http://127.0.0.1:8032/manager?onboarding=1&next="))

        dummy_user = User.objects.create_user(email="helper@iyou.me")
        with override_settings(IYOU_LINK_BASE_URL="http://iyou-link.identity.svc.cluster.local:8032"):
            fallback = _resolve_post_auth_redirect("https://wun.iyou.me/?map=open", dummy_user, is_new_user=True)
            self.assertEqual(fallback, "https://wun.iyou.me/?map=open")

    def test_desktop_verify_signature_routes_new_direct_signup_and_preserves_returning_and_oidc(self) -> None:
        priv, holder_did = self._new_keypair()

        challenge_1 = "onboard-desktop-new-01"
        cache.set(challenge_1, json.dumps({"status": "pending", "did": None}), timeout=300)
        resp_new = self.client.post(
            reverse("auth_bridge:verify_signature"),
            data=json.dumps({
                "verifiable_presentation": _sign_vp(priv, holder_did, challenge_1),
                "challenge": challenge_1,
                "next_url": "https://wun.iyou.me/?map=open",
            }),
            content_type="application/json",
        )
        self.assertEqual(resp_new.status_code, 200)
        body_new = resp_new.json()
        self.assertTrue(body_new["user"]["is_new_user"])
        parsed_new = urlparse(body_new["redirect_url"])
        self.assertEqual(f"{parsed_new.scheme}://{parsed_new.netloc}{parsed_new.path}", "https://link.iyou.me/manager")
        qs_new = parse_qs(parsed_new.query)
        self.assertEqual(qs_new["onboarding"], ["1"])
        self.assertEqual(qs_new["next"], ["https://wun.iyou.me/?map=open"])

        challenge_2 = "onboard-desktop-return-02"
        cache.set(challenge_2, json.dumps({"status": "pending", "did": None}), timeout=300)
        resp_ret = self.client.post(
            reverse("auth_bridge:verify_signature"),
            data=json.dumps({
                "verifiable_presentation": _sign_vp(priv, holder_did, challenge_2),
                "challenge": challenge_2,
                "next_url": "https://wun.iyou.me/?map=open",
            }),
            content_type="application/json",
        )
        self.assertEqual(resp_ret.status_code, 200)
        body_ret = resp_ret.json()
        self.assertFalse(body_ret["user"]["is_new_user"])
        self.assertEqual(body_ret["redirect_url"], "https://wun.iyou.me/?map=open")

        priv_oidc, holder_did_oidc = self._new_keypair()
        challenge_3 = "onboard-desktop-oidc-03"
        oidc_url = self._oidc_authorize_url(state="desktop-oidc-state")
        cache.set(challenge_3, json.dumps({"status": "pending", "did": None}), timeout=300)
        resp_oidc = self.client.post(
            reverse("auth_bridge:verify_signature"),
            data=json.dumps({
                "verifiable_presentation": _sign_vp(priv_oidc, holder_did_oidc, challenge_3),
                "challenge": challenge_3,
                "next_url": oidc_url,
            }),
            content_type="application/json",
        )
        self.assertEqual(resp_oidc.status_code, 200)
        body_oidc = resp_oidc.json()
        self.assertTrue(body_oidc["user"]["is_new_user"])
        self.assertEqual(body_oidc["redirect_url"], oidc_url)

    def test_mobile_oob_routes_new_direct_signup_and_preserves_returning_and_oidc(self) -> None:
        priv, holder_did = self._new_keypair()

        challenge_1 = "onboard-mobile-new-01"
        cache.set(
            challenge_1,
            json.dumps({"status": "pending", "did": None, "next_url": "https://wun.iyou.me/?map=open"}),
            timeout=300,
        )
        solve_1 = self.client.post(
            reverse("auth_bridge:mobile_verify"),
            data=json.dumps({
                "verifiable_presentation": _sign_vp(priv, holder_did, challenge_1),
                "challenge": challenge_1,
            }),
            content_type="application/json",
        )
        self.assertEqual(solve_1.status_code, 200)
        poll_1 = self.client.get(reverse("auth_bridge:challenge_status", kwargs={"challenge_id": challenge_1}))
        self.assertEqual(poll_1.status_code, 200)
        self.assertEqual(
            poll_1.json()["redirect_url"],
            _build_new_user_onboarding_url("https://wun.iyou.me/?map=open"),
        )

        challenge_2 = "onboard-mobile-return-02"
        cache.set(
            challenge_2,
            json.dumps({"status": "pending", "did": None, "next_url": "https://wun.iyou.me/?map=open"}),
            timeout=300,
        )
        self.client.post(
            reverse("auth_bridge:mobile_verify"),
            data=json.dumps({
                "verifiable_presentation": _sign_vp(priv, holder_did, challenge_2),
                "challenge": challenge_2,
            }),
            content_type="application/json",
        )
        poll_2 = self.client.get(reverse("auth_bridge:challenge_status", kwargs={"challenge_id": challenge_2}))
        self.assertEqual(poll_2.status_code, 200)
        self.assertEqual(poll_2.json()["redirect_url"], "https://wun.iyou.me/?map=open")

        priv_oidc, holder_did_oidc = self._new_keypair()
        challenge_3 = "onboard-mobile-oidc-03"
        oidc_url = self._oidc_authorize_url(state="mobile-oidc-state")
        cache.set(
            challenge_3,
            json.dumps({"status": "pending", "did": None, "next_url": oidc_url}),
            timeout=300,
        )
        self.client.post(
            reverse("auth_bridge:mobile_verify"),
            data=json.dumps({
                "verifiable_presentation": _sign_vp(priv_oidc, holder_did_oidc, challenge_3),
                "challenge": challenge_3,
            }),
            content_type="application/json",
        )
        poll_3 = self.client.get(reverse("auth_bridge:challenge_status", kwargs={"challenge_id": challenge_3}))
        self.assertEqual(poll_3.status_code, 200)
        self.assertTrue(poll_3.json()["redirect_url"].startswith("https://satellite.iyou.me/callback/?code="))
        self.assertIn("state=mobile-oidc-state", poll_3.json()["redirect_url"])

    def test_email_otp_routes_new_direct_signup_through_disclaimer_and_preserves_returning_and_oidc(self) -> None:
        expected_onboarding = _build_new_user_onboarding_url("https://wun.iyou.me/?map=open")

        new_email = "new_otp_onboarding@iyou.me"
        cache.set(
            f"email_otp:{new_email}",
            json.dumps({
                "otp": "123456",
                "token": "tok-new-1",
                "next_url": "https://wun.iyou.me/?map=open",
                "email": new_email,
            }),
            timeout=300,
        )
        resp_new = self.client.post(
            reverse("auth_bridge:email_verify"),
            data=json.dumps({"email": new_email, "otp": "123456"}),
            content_type="application/json",
        )
        self.assertEqual(resp_new.status_code, 200)
        self.assertEqual(resp_new.json()["redirect_url"], expected_onboarding)

        ack_resp = self.client.post(
            reverse("auth_bridge:legal_disclaimer_acknowledge"),
            data=json.dumps({"consent_accepted": True}),
            content_type="application/json",
        )
        self.assertEqual(ack_resp.status_code, 200)
        self.assertEqual(ack_resp.json()["redirect_url"], expected_onboarding)

        cache.set(
            f"email_otp:{new_email}",
            json.dumps({
                "otp": "654321",
                "token": "tok-ret-2",
                "next_url": "https://wun.iyou.me/?map=open",
                "email": new_email,
            }),
            timeout=300,
        )
        resp_ret = self.client.post(
            reverse("auth_bridge:email_verify"),
            data=json.dumps({"email": new_email, "otp": "654321"}),
            content_type="application/json",
        )
        self.assertEqual(resp_ret.status_code, 200)
        self.assertEqual(resp_ret.json()["redirect_url"], "https://wun.iyou.me/?map=open")

        oidc_email = "new_otp_oidc@iyou.me"
        oidc_url = self._oidc_authorize_url(state="otp-oidc-state")
        cache.set(
            f"email_otp:{oidc_email}",
            json.dumps({
                "otp": "111222",
                "token": "tok-oidc-3",
                "next_url": oidc_url,
                "email": oidc_email,
            }),
            timeout=300,
        )
        oidc_client = Client()
        resp_oidc = oidc_client.post(
            reverse("auth_bridge:email_verify"),
            data=json.dumps({"email": oidc_email, "otp": "111222"}),
            content_type="application/json",
        )
        self.assertEqual(resp_oidc.status_code, 200)
        self.assertTrue(resp_oidc.json()["redirect_url"].startswith("https://satellite.iyou.me/callback/?code="))
        self.assertIn("state=otp-oidc-state", resp_oidc.json()["redirect_url"])
        self.assertEqual(oidc_client.session.get("post_disclaimer_redirect"), oidc_url)

    def test_oauth_callback_routes_new_direct_signup_and_preserves_returning_and_oidc(self) -> None:
        expected_onboarding = _build_new_user_onboarding_url("https://wun.iyou.me")

        with patch(
            "auth_bridge.views_oauth.OAuthCallbackView._exchange_code",
            return_value={"access_token": "mock-token"},
        ), patch(
            "auth_bridge.views_oauth.OAuthCallbackView._fetch_userinfo",
            return_value={
                "sub": "oauth-new-uid-001",
                "email": "brand_new_oauth@iyou.me",
                "email_verified": True,
            },
        ):
            session = self.client.session
            session["oauth_state"] = "state-new-oauth"
            session["oauth_provider"] = "google"
            session.save()

            resp_new = self.client.get(
                reverse("auth_bridge:oauth_callback", kwargs={"provider": "google"}),
                {"state": "state-new-oauth", "code": "code-1"},
            )
            self.assertEqual(resp_new.status_code, 302)
            self.assertTrue(resp_new["Location"].startswith(reverse("auth_bridge:legal_disclaimer")))
            loc_qs = parse_qs(urlparse(resp_new["Location"]).query)
            self.assertEqual(loc_qs["next"], [expected_onboarding])

            ack_resp = self.client.post(
                reverse("auth_bridge:legal_disclaimer_acknowledge"),
                data=json.dumps({"consent_accepted": True}),
                content_type="application/json",
            )
            self.assertEqual(ack_resp.status_code, 200)
            self.assertEqual(ack_resp.json()["redirect_url"], expected_onboarding)

        with patch(
            "auth_bridge.views_oauth.OAuthCallbackView._exchange_code",
            return_value={"access_token": "mock-token"},
        ), patch(
            "auth_bridge.views_oauth.OAuthCallbackView._fetch_userinfo",
            return_value={
                "sub": "oauth-new-uid-001",
                "email": "brand_new_oauth@iyou.me",
                "email_verified": True,
            },
        ):
            session = self.client.session
            session["oauth_state"] = "state-ret-oauth"
            session["oauth_provider"] = "google"
            session.save()

            resp_ret = self.client.get(
                reverse("auth_bridge:oauth_callback", kwargs={"provider": "google"}),
                {"state": "state-ret-oauth", "code": "code-2"},
            )
            self.assertEqual(resp_ret.status_code, 302)
            self.assertEqual(resp_ret["Location"], "https://wun.iyou.me")

        oidc_client = Client()
        oidc_url = self._oidc_authorize_url(state="oauth-oidc-state")
        with patch(
            "auth_bridge.views_oauth.OAuthCallbackView._exchange_code",
            return_value={"access_token": "mock-token"},
        ), patch(
            "auth_bridge.views_oauth.OAuthCallbackView._fetch_userinfo",
            return_value={
                "sub": "oauth-oidc-uid-002",
                "email": "new_oauth_oidc@iyou.me",
                "email_verified": True,
            },
        ):
            session = oidc_client.session
            session["oauth_state"] = "state-oidc-oauth"
            session["oauth_provider"] = "google"
            session["oauth_next"] = oidc_url
            session.save()

            resp_oidc = oidc_client.get(
                reverse("auth_bridge:oauth_callback", kwargs={"provider": "google"}),
                {"state": "state-oidc-oauth", "code": "code-3"},
            )
            self.assertEqual(resp_oidc.status_code, 302)
            self.assertTrue(resp_oidc["Location"].startswith(reverse("auth_bridge:legal_disclaimer")))
            oidc_next = parse_qs(urlparse(resp_oidc["Location"]).query)["next"][0]
            self.assertTrue(oidc_next.startswith("https://satellite.iyou.me/callback/?code="))
            self.assertIn("state=oauth-oidc-state", oidc_next)

    @override_settings(SYSTEM_GATE_ENABLED=True, BETA_INVITE_KEYS=["ONBOARD-INVITE-KEY"])
    def test_redeem_beta_invite_routes_new_default_wun_and_keeps_airlock_root(self) -> None:
        session = self.client.session
        session["verified_pending_did"] = "did:key:z6MkNewAirlockWunUser"
        session["verified_pending_next_url"] = "https://wun.iyou.me/?map=open"
        session.save()

        resp_wun = self.client.post(
            reverse("auth_bridge:gate_redeem"),
            {"invite_key": "ONBOARD-INVITE-KEY"},
        )
        self.assertEqual(resp_wun.status_code, 302)
        self.assertTrue(resp_wun["Location"].startswith(reverse("auth_bridge:legal_disclaimer")))
        expected_onboarding = _build_new_user_onboarding_url("https://wun.iyou.me/?map=open")
        self.assertEqual(parse_qs(urlparse(resp_wun["Location"]).query)["next"], [expected_onboarding])

        airlock_client = Client()
        session2 = airlock_client.session
        session2["verified_pending_did"] = "did:key:z6MkNewAirlockRootUser"
        session2.save()
        resp_root = airlock_client.get(reverse("airlock"), {"invite": "ONBOARD-INVITE-KEY"})
        self.assertEqual(resp_root.status_code, 302)
        self.assertEqual(parse_qs(urlparse(resp_root["Location"]).query)["next"], ["/"])

    def test_authenticated_dashboard_renders_link_deck_shortcut(self) -> None:
        user = User.objects.create_user(
            email="dash_shortcut@iyou.me",
            custodial_did="did:web:iyou.me:user:dash-shortcut-01",
            show_legal_disclaimer=False,
        )
        self.client.force_login(user, backend="auth_bridge.backend.DIDAuthBackend")
        resp = self.client.get(reverse("auth_bridge:login"))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode("utf-8")
        self.assertIn('href="https://link.iyou.me/manager"', html)
        self.assertIn("Customize @handle &amp; Link Deck ↗", html)
        self.assertIn("Enter iyou_wun", html)
