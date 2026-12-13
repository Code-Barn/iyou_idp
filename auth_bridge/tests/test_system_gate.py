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
Sovereign Airlock gate tests:

- Non-admin DIDs are shown the beta gate when SYSTEM_GATE_ENABLED=True
- ADMIN_DID completes DID authentication and the OIDC code exchange unhindered
- Approved beta DIDs and redeemable invite keys unlock access
- iyou_home download modal is gated for unauthorized visitors
"""

import json
import urllib.parse
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from django.contrib.admin.sites import AdminSite
from django.db import DatabaseError
from django.test import Client as TestClient, RequestFactory, TestCase, override_settings
from django.template.loader import render_to_string
from django.urls import reverse
from oidc_provider.models import Client as OIDCClient, ResponseType, RSAKey as OIDCRSAKey

from auth_bridge.admin import AirlockSettingsAdmin
from auth_bridge.models import AirlockSettings, User
from auth_bridge.resilient_cache import cache
from auth_bridge.tests import _make_did, _sign
from auth_bridge.views import _airlock_toggles, _did_passes_gate


class SovereignAirlockGateTest(TestCase):
    """Gate behavior on the DID challenge/verify flow."""

    def setUp(self):
        self.client = TestClient()
        self.private_key = ed25519.Ed25519PrivateKey.generate()
        pub_bytes = self.private_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        self.did = _make_did(pub_bytes)

    def _master_vp(self, challenge: str, holder: str = None) -> dict:
        holder = holder or self.did
        return _sign(
            {
                "@context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiablePresentation"],
                "holder": holder,
                "challenge": challenge,
                "verifiableCredential": [],
                "issuer": holder,
            },
            self.private_key,
        )

    def _challenge(self) -> str:
        resp = self.client.post(reverse("auth_bridge:challenge"), content_type="application/json")
        return resp.json()["challenge"]

    def _verify(self, challenge: str, vp: dict = None, next_url: str = "/openid/authorize/"):
        return self.client.post(
            reverse("auth_bridge:verify_signature"),
            data=json.dumps({
                "verifiable_presentation": vp or self._master_vp(challenge),
                "challenge": challenge,
                "next_url": next_url,
            }),
            content_type="application/json",
        )

    def test_non_admin_did_receives_gate_screen_when_gate_enabled(self):
        with override_settings(SYSTEM_GATE_ENABLED=True, ADMIN_DID="did:key:unrelated-admin"):
            challenge = self._challenge()
            resp = self._verify(challenge)

        self.assertEqual(resp.status_code, 403)
        body = resp.content.decode("utf-8")
        self.assertIn("Private Beta", body)
        self.assertIn("Access is currently limited to authorized keys", body)
        self.assertIn('name="invite_key"', body)
        self.assertIn('name="did"', body)
        self.assertIn("waitlist", body.lower())
        self.assertIn("Cryptographic Key Verified", body)
        self.assertIn(f'value="{self.did}"', body)
        self.assertIn("readonly", body)

        # Verified pending DID is stashed in session for seamless redemption
        self.assertEqual(self.client.session.get("verified_pending_did"), self.did)

        # No session or user may be minted for an airlocked DID.
        self.assertFalse(User.objects.filter(custodial_did=self.did).exists())

    def test_admin_did_completes_oidc_exchange_unhindered(self):
        rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = rsa_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        OIDCRSAKey.objects.create(key=pem.decode())

        code_type, _ = ResponseType.objects.get_or_create(value="code")
        client_obj = OIDCClient.objects.create(
            name="Admin Test Client",
            client_type="confidential",
            client_id="admin-test-client",
            client_secret="admin-test-secret",
            jwt_alg="RS256",
            _redirect_uris="http://testclient/callback/\n",
            _scope="openid profile",
            require_consent=False,
            reuse_consent=True,
        )
        client_obj.response_types.add(code_type)

        with override_settings(SYSTEM_GATE_ENABLED=True, ADMIN_DID=self.did):
            challenge = self._challenge()
            oidc_authorize = (
                f"/openid/authorize/"
                f"?client_id={client_obj.client_id}"
                f"&response_type=code"
                f"&redirect_uri=http://testclient/callback/"
                f"&scope=openid+profile"
                f"&state=admin-state"
                f"&nonce=admin-nonce"
            )
            resp = self._verify(challenge, next_url=oidc_authorize)

        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertTrue(body["success"])
        self.assertEqual(body["user"]["did"], self.did)

        user = User.objects.get(custodial_did=self.did)
        self.assertTrue(user.is_staff)
        self.assertTrue(user.is_superuser)

        # The server-side Legal Gate requires one affirmative acknowledgment
        # before the front-channel will issue a code; complete it for the
        # admin so the OIDC exchange proceeds unhindered.
        with override_settings(SYSTEM_GATE_ENABLED=True, ADMIN_DID=self.did):
            ack = self.client.post(
                reverse("auth_bridge:legal_disclaimer_acknowledge"),
                data=json.dumps({"consent_accepted": True}),
                content_type="application/json",
            )
        self.assertEqual(ack.status_code, 200)

        # OIDC front-channel authorize must issue a code without stumbling on the gate.
        authorize = None
        with override_settings(SYSTEM_GATE_ENABLED=True, ADMIN_DID=self.did):
            authorize = self.client.get(
                reverse("oidc_provider:authorize"),
                {
                    "client_id": client_obj.client_id,
                    "response_type": "code",
                    "redirect_uri": "http://testclient/callback/",
                    "scope": "openid profile",
                    "state": "admin-state",
                    "nonce": "admin-nonce",
                },
            )
        self.assertEqual(authorize.status_code, 302)
        location = authorize["Location"]
        self.assertTrue(location.startswith("http://testclient/callback/"))
        code = urllib.parse.parse_qs(urllib.parse.urlparse(location).query).get("code", [None])[0]
        self.assertIsNotNone(code)

        # Token exchange completes the OIDC flow unhindered.
        token = self.client.post(
            reverse("pkce_token"),
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "http://testclient/callback/",
                "client_id": client_obj.client_id,
                "client_secret": client_obj.client_secret,
            },
        )
        self.assertEqual(token.status_code, 200)
        token_body = token.json()
        self.assertIn("access_token", token_body)
        self.assertIn("id_token", token_body)

    def test_allowlisted_did_authenticates_when_gate_enabled(self):
        with override_settings(SYSTEM_GATE_ENABLED=True, BETA_ACCESS_ALLOWLIST=[self.did]):
            challenge = self._challenge()
            resp = self._verify(challenge)

        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()["success"])

    def test_gate_disabled_allows_non_admin_did(self):
        with override_settings(SYSTEM_GATE_ENABLED=False):
            challenge = self._challenge()
            resp = self._verify(challenge)

        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()["success"])

    def test_gate_tripped_user_auto_login_and_oidc_code_on_invite_redemption(self):
        """
        Verify that a non-admin user whose signature trips the Sovereign Airlock
        gate can redeem an invite key and receive an active session and OIDC code
        without signing a second challenge.
        """
        rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = rsa_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        OIDCRSAKey.objects.create(key=pem.decode())

        code_type, _ = ResponseType.objects.get_or_create(value="code")
        client_obj = OIDCClient.objects.create(
            name="Gate Test Client",
            client_type="confidential",
            client_id="gate-test-client",
            client_secret="gate-test-secret",
            jwt_alg="RS256",
            _redirect_uris="http://testclient/callback/\n",
            _scope="openid profile",
            require_consent=False,
            reuse_consent=True,
        )
        client_obj.response_types.add(code_type)

        oidc_authorize = (
            f"/openid/authorize/"
            f"?client_id={client_obj.client_id}"
            f"&response_type=code"
            f"&redirect_uri=http://testclient/callback/"
            f"&scope=openid+profile"
            f"&state=airlock-state"
            f"&nonce=airlock-nonce"
        )

        with override_settings(
            SYSTEM_GATE_ENABLED=True,
            ADMIN_DID="did:key:unrelated-admin",
            BETA_INVITE_KEYS=["INVITE-BETA-001"],
        ):
            # 1. User signs challenge, but trips the Sovereign Airlock gate
            challenge = self._challenge()
            verify_resp = self._verify(challenge, next_url=oidc_authorize)
            self.assertEqual(verify_resp.status_code, 403)

            # 2. Verify DID is stashed in session and rendered readonly with green badge
            self.assertEqual(self.client.session.get("verified_pending_did"), self.did)
            body = verify_resp.content.decode("utf-8")
            self.assertIn("Cryptographic Key Verified", body)
            self.assertIn(f'value="{self.did}"', body)
            self.assertIn("readonly", body)

            # 3. User submits invite key to redeem_beta_invite
            redeem_resp = self.client.post(
                reverse("auth_bridge:gate_redeem"),
                {
                    "invite_key": "INVITE-BETA-001",
                    "did": self.did,
                    "next_url": oidc_authorize,
                },
            )

            # 4. User is automatically logged in and pending DID is consumed
            self.assertIsNone(self.client.session.get("verified_pending_did"))
            user = User.objects.get(custodial_did=self.did)
            self.assertIsNotNone(user)
            self.assertEqual(str(self.client.session["_auth_user_id"]), str(user.id))

            # 5. Since new user defaults to show_legal_disclaimer=True, redirected to disclaimer
            self.assertEqual(redeem_resp.status_code, 302)
            self.assertIn(reverse("auth_bridge:legal_disclaimer"), redeem_resp["Location"])

            # 6. Acknowledge disclaimer
            ack = self.client.post(
                reverse("auth_bridge:legal_disclaimer_acknowledge"),
                data=json.dumps({"consent_accepted": True}),
                content_type="application/json",
            )
            self.assertEqual(ack.status_code, 200)

            guest_user = User.objects.get(custodial_did=self.did)
            guest_user.age_bracket = "ADULT"
            guest_user.save(update_fields=["age_bracket"])

            # 7. Front-channel authorize now yields OIDC code without signing again
            authorize = self.client.get(
                reverse("oidc_provider:authorize"),
                {
                    "client_id": client_obj.client_id,
                    "response_type": "code",
                    "redirect_uri": "http://testclient/callback/",
                    "scope": "openid profile",
                    "state": "airlock-state",
                    "nonce": "airlock-nonce",
                },
            )
            self.assertEqual(authorize.status_code, 302)
            location = authorize["Location"]
            self.assertTrue(location.startswith("http://testclient/callback/"))
            code = urllib.parse.parse_qs(urllib.parse.urlparse(location).query).get("code", [None])[0]
            self.assertIsNotNone(code)

            # 8. Token exchange succeeds with active session
            token = self.client.post(
                reverse("pkce_token"),
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": "http://testclient/callback/",
                    "client_id": client_obj.client_id,
                    "client_secret": client_obj.client_secret,
                },
            )
            self.assertEqual(token.status_code, 200)
            token_body = token.json()
            self.assertIn("access_token", token_body)
            self.assertIn("id_token", token_body)

    def test_gate_tripped_user_pre_consented_receives_direct_oidc_code(self):
        """
        Verify that a user who has already accepted the legal disclaimer is
        immediately redirected with an OIDC authorization code on invite redemption.
        """
        User.objects.create(custodial_did=self.did, email=None, show_legal_disclaimer=False)

        rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = rsa_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        OIDCRSAKey.objects.create(key=pem.decode())

        code_type, _ = ResponseType.objects.get_or_create(value="code")
        client_obj = OIDCClient.objects.create(
            name="Direct Code Client",
            client_type="confidential",
            client_id="direct-code-client",
            client_secret="direct-code-secret",
            jwt_alg="RS256",
            _redirect_uris="http://testclient/callback/\n",
            _scope="openid profile",
            require_consent=False,
            reuse_consent=True,
        )
        client_obj.response_types.add(code_type)

        oidc_authorize = (
            f"/openid/authorize/"
            f"?client_id={client_obj.client_id}"
            f"&response_type=code"
            f"&redirect_uri=http://testclient/callback/"
            f"&scope=openid+profile"
            f"&state=direct-state"
            f"&nonce=direct-nonce"
        )

        with override_settings(
            SYSTEM_GATE_ENABLED=True,
            ADMIN_DID="did:key:unrelated-admin",
            BETA_INVITE_KEYS=["INVITE-BETA-002"],
        ):
            challenge = self._challenge()
            verify_resp = self._verify(challenge, next_url=oidc_authorize)
            self.assertEqual(verify_resp.status_code, 403)

            # Redeem invite key
            redeem_resp = self.client.post(
                reverse("auth_bridge:gate_redeem"),
                {
                    "invite_key": "INVITE-BETA-002",
                    "did": self.did,
                    "next_url": oidc_authorize,
                },
            )

            # Direct 302 to client callback with code
            self.assertEqual(redeem_resp.status_code, 302)
            location = redeem_resp["Location"]
            self.assertTrue(location.startswith("http://testclient/callback/"))
            code = urllib.parse.parse_qs(urllib.parse.urlparse(location).query).get("code", [None])[0]
            self.assertIsNotNone(code)
            self.assertIn("state=direct-state", location)
            self.assertEqual(str(self.client.session["_auth_user_id"]), str(User.objects.get(custodial_did=self.did).id))


class BetaGateRedemptionTest(TestCase):
    """Invite-key redemption stamps the browser session with beta access."""

    def setUp(self):
        self.client = TestClient()

    def test_valid_invite_key_grants_beta_session_and_redirects(self):
        with override_settings(BETA_INVITE_KEYS=["INVITE-BETA-001"]):
            resp = self.client.post(
                reverse("auth_bridge:gate_redeem"),
                {"invite_key": "INVITE-BETA-001", "next_url": "/auth/login/"},
            )

        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], "/auth/login/")
        self.assertTrue(self.client.session.get("beta_access"))

    def test_invalid_invite_key_rerenders_gate_without_access(self):
        resp = self.client.post(
            reverse("auth_bridge:gate_redeem"),
            {"invite_key": "NOT-ISSUED", "next_url": "/auth/login/"},
        )
        self.assertEqual(resp.status_code, 403)
        self.assertIn("not been issued", resp.content.decode("utf-8"))
        self.assertIsNone(self.client.session.get("beta_access"))

    def test_allowlisted_did_submission_grants_beta_session(self):
        with override_settings(BETA_ACCESS_ALLOWLIST=["did:key:beta-tester-one"]):
            resp = self.client.post(
                reverse("auth_bridge:gate_redeem"),
                {"did": "did:key:beta-tester-one", "next_url": "/auth/login/"},
            )
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(self.client.session.get("beta_access"))

    def test_gate_page_renders_with_waitlist_inputs(self):
        resp = self.client.get(reverse("auth_bridge:gate"))
        self.assertEqual(resp.status_code, 403)
        body = resp.content.decode("utf-8")
        self.assertIn("Sovereign Mesh Airlock", body)
        self.assertIn('name="invite_key"', body)
        self.assertIn('name="did"', body)

    def test_gate_page_renders_with_verified_did_badge_and_readonly_input(self):
        session = self.client.session
        session["verified_pending_did"] = "did:key:test-pending-did"
        session.save()

        resp = self.client.get(reverse("auth_bridge:gate"))
        self.assertEqual(resp.status_code, 403)
        body = resp.content.decode("utf-8")
        self.assertIn("Cryptographic Key Verified", body)
        self.assertIn('value="did:key:test-pending-did"', body)
        self.assertIn("readonly", body)


class GatedDownloadModalTest(TestCase):
    """iyou_home desktop downloads are gated behind admin/beta access."""

    def setUp(self):
        self.client = TestClient()

    def test_ungated_visitor_sees_early_access_card(self):
        resp = self.client.get(reverse("auth_bridge:login"))
        body = resp.content.decode("utf-8")
        self.assertIn("Early Access Key Required", body)
        self.assertNotIn("Code-Barn/iyou_home/releases/download/", body)

    def test_beta_session_visitor_sees_real_download_links(self):
        session = self.client.session
        session["beta_access"] = True
        session.save()

        resp = self.client.get(reverse("auth_bridge:login"))
        body = resp.content.decode("utf-8")
        self.assertNotIn("Early Access Key Required", body)
        self.assertIn("https://github.com/Code-Barn/iyou_home/releases/download/", body)

    def test_admin_user_sees_real_download_links_in_modal(self):
        admin = User.objects.create_user(
            email="admin_modal@iyou.me",
            custodial_did="did:key:modal-admin",
        )
        request = RequestFactory().get("/auth/login/")
        request.user = admin

        with override_settings(ADMIN_DID="did:key:modal-admin"):
            html = render_to_string(
                "auth_bridge/_download_modal.html",
                context={},
                request=request,
            )

        self.assertNotIn("Early Access Key Required", html)
        self.assertIn("https://github.com/Code-Barn/iyou_home/releases/download/", html)


class DisclaimerAuthorizeGateTest(TestCase):
    """Server-side legal hard gate on the OIDC front-channel."""

    def setUp(self):
        self.client = TestClient()

        rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = rsa_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        OIDCRSAKey.objects.create(key=pem.decode())

        code_type, _ = ResponseType.objects.get_or_create(value="code")
        self.client_obj = OIDCClient.objects.create(
            name="Disclaimer Test Client",
            client_type="confidential",
            client_id="disclaimer-test-client",
            client_secret="disclaimer-test-secret",
            jwt_alg="RS256",
            _redirect_uris="http://testclient/callback/\n",
            _scope="openid profile",
            require_consent=False,
            reuse_consent=True,
        )
        self.client_obj.response_types.add(code_type)

        self.admin_did = "did:key:disclaimer-admin"
        self.user = User.objects.create_user(
            email="disclaimer_admin@iyou.me",
            custodial_did=self.admin_did,
            show_legal_disclaimer=True,
            age_bracket="ADULT",
        )

    def _authorize(self):
        return self.client.get(
            reverse("sovereign_authorize"),
            {
                "client_id": self.client_obj.client_id,
                "response_type": "code",
                "redirect_uri": "http://testclient/callback/",
                "scope": "openid profile",
                "state": "disclaimer-state",
                "nonce": "disclaimer-nonce",
            },
        )

    def test_authorize_endpoint_blocks_when_disclaimer_unacknowledged(self):
        self.client.force_login(self.user, backend="django.contrib.auth.backends.ModelBackend")
        with override_settings(SYSTEM_GATE_ENABLED=True, ADMIN_DID=self.admin_did):
            resp = self._authorize()

        # A 302 to the legal disclaimer page, NOT a code redirect.
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp["Location"].startswith(reverse("auth_bridge:legal_disclaimer")))
        next_param = urllib.parse.parse_qs(
            urllib.parse.urlparse(resp["Location"]).query
        ).get("next", [None])[0]
        self.assertIsNotNone(next_param)
        self.assertIn("client_id=disclaimer-test-client", next_param)
        self.assertIn("state=disclaimer-state", next_param)

        resumed = self.client.session.get("post_disclaimer_redirect")
        self.assertIsNotNone(resumed)
        self.assertIn("client_id=disclaimer-test-client", resumed)
        self.assertIn("state=disclaimer-state", resumed)

    def test_authorize_endpoint_proceeds_after_disclaimer_acknowledged(self):
        self.client.force_login(self.user, backend="django.contrib.auth.backends.ModelBackend")
        with override_settings(SYSTEM_GATE_ENABLED=True, ADMIN_DID=self.admin_did):
            blocked = self._authorize()
            self.assertTrue(blocked["Location"].startswith(reverse("auth_bridge:legal_disclaimer")))

            ack = self.client.post(
                reverse("auth_bridge:legal_disclaimer_acknowledge"),
                data=json.dumps({"consent_accepted": True}),
                content_type="application/json",
            )

            # OIDC flow now completes unhindered with a real authorization code.
            authorize = self._authorize()

        self.assertEqual(ack.status_code, 200)
        ack_data = ack.json()
        self.assertTrue(ack_data["success"])
        self.assertFalse(ack_data["show_legal_disclaimer"])

        self.user.refresh_from_db()
        self.assertFalse(self.user.show_legal_disclaimer)
        self.assertIsNotNone(self.user.disclaimer_acknowledged_at)

        self.assertEqual(authorize.status_code, 302)
        location = authorize["Location"]
        self.assertTrue(location.startswith("http://testclient/callback/"))
        code = urllib.parse.parse_qs(urllib.parse.urlparse(location).query).get("code", [None])[0]
        self.assertIsNotNone(code)

class HybridAirlockToggleTest(TestCase):
    def setUp(self) -> None:
        cache.clear()
        self.factory = RequestFactory()

    def _request(self):
        request = self.factory.get("/auth/login/")
        request.session = {}
        return request

    def test_sovereign_open_managed_gated_matrix(self) -> None:
        AirlockSettings.objects.create(sovereign_gate_enabled=False, managed_gate_enabled=True)
        cache.clear()
        with override_settings(SYSTEM_GATE_ENABLED=True, ADMIN_DID="did:key:unrelated-admin"):
            self.assertTrue(_did_passes_gate(self._request(), "did:key:stranger"))
            self.assertFalse(_did_passes_gate(self._request(), "did:web:iyou.me:user:stranger"))
            sovereign_user = User(custodial_did="did:web:iyou.me:user:abc", account_tier="sovereign", is_sovereign=True)
            self.assertTrue(_did_passes_gate(self._request(), "did:web:iyou.me:user:abc", user=sovereign_user))

    def test_managed_open_sovereign_gated_matrix(self) -> None:
        AirlockSettings.objects.create(sovereign_gate_enabled=True, managed_gate_enabled=False)
        cache.clear()
        with override_settings(SYSTEM_GATE_ENABLED=True, ADMIN_DID="did:key:unrelated-admin"):
            self.assertFalse(_did_passes_gate(self._request(), "did:key:stranger"))
            self.assertTrue(_did_passes_gate(self._request(), "did:web:iyou.me:user:stranger"))

    def test_system_gate_disabled_overrides_airlock_settings(self) -> None:
        AirlockSettings.objects.create(sovereign_gate_enabled=True, managed_gate_enabled=True)
        cache.clear()
        with override_settings(SYSTEM_GATE_ENABLED=False):
            self.assertEqual(_airlock_toggles(), {"sovereign": False, "managed": False})
            self.assertTrue(_did_passes_gate(self._request(), "did:key:stranger"))
            self.assertTrue(_did_passes_gate(self._request(), "did:web:iyou.me:user:stranger"))

    def test_airlock_toggles_cached_with_timeout_30(self) -> None:
        AirlockSettings.objects.create(sovereign_gate_enabled=False, managed_gate_enabled=True)
        cache.clear()
        with override_settings(SYSTEM_GATE_ENABLED=True):
            with patch.object(cache, "set", wraps=cache.set) as mock_set:
                toggles = _airlock_toggles()
            self.assertEqual(toggles, {"sovereign": False, "managed": True})
            mock_set.assert_called_once_with(
                "airlock:settings:v1",
                {"sovereign": False, "managed": True},
                timeout=30,
            )
            self.assertEqual(cache.get("airlock:settings:v1"), toggles)

    def test_admin_save_model_invalidates_toggles_cache(self) -> None:
        row = AirlockSettings.objects.create(sovereign_gate_enabled=True, managed_gate_enabled=True)
        cache.set("airlock:settings:v1", {"sovereign": True, "managed": True}, timeout=30)
        admin_user = User.objects.create_user(email="airlock-admin@example.com")
        request = self.factory.post("/admin/auth_bridge/airlocksettings/1/change/")
        request.user = admin_user
        row.managed_gate_enabled = False
        AirlockSettingsAdmin(AirlockSettings, AdminSite()).save_model(request, row, form=None, change=True)
        self.assertIsNone(cache.get("airlock:settings:v1"))
        row.refresh_from_db()
        self.assertEqual(row.updated_by, admin_user)

    def test_airlock_toggles_database_error_fails_closed(self) -> None:
        cache.clear()
        with override_settings(SYSTEM_GATE_ENABLED=True):
            with patch.object(AirlockSettings.objects, "get_or_create", side_effect=DatabaseError("down")):
                self.assertEqual(_airlock_toggles(), {"sovereign": True, "managed": True})
