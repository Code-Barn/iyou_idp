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

from datetime import timedelta
import json
import shutil
import subprocess
from typing import Any
from unittest.mock import MagicMock, patch

import base58
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from django.core.exceptions import ValidationError
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from oidc_provider.models import Client as OIDCClient, ResponseType, Token
import requests

from auth_bridge.jcs import canonicalize_jcs_bytes
from auth_bridge.models import User
from auth_bridge.oidc import custom_id_token_claims, custom_userinfo_claims
from auth_bridge.resilient_cache import cache


SAMPLE_NOSTR_PUBKEY = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"


def _make_did(pub_bytes: bytes) -> str:
    multicodec = bytes([0xED, 0x01]) + pub_bytes
    return f"did:key:z{base58.b58encode(multicodec).decode('ascii')}"


def _sign_vp(
    priv: ed25519.Ed25519PrivateKey,
    holder_did: str,
    challenge: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "type": ["VerifiablePresentation"],
        "holder": holder_did,
        "challenge": challenge,
        "verifiableCredential": [],
    }
    if extra:
        body.update(extra)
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


class NostrPersonaModelAndClaimsTests(TestCase):
    def setUp(self) -> None:
        self.client = Client()
        code_type, _ = ResponseType.objects.get_or_create(value="code")
        self.oidc_client = OIDCClient.objects.create(
            name="RFC007 Claims Client",
            client_type="public",
            client_id="rfc007-claims-client",
            jwt_alg="RS256",
            _redirect_uris="https://satellite.iyou.me/callback/\n",
            _scope="openid profile email",
            require_consent=False,
            reuse_consent=True,
        )
        self.oidc_client.response_types.add(code_type)

    def test_user_model_normalizes_nostr_pubkey_and_blocks_l0_or_invalid_values(self) -> None:
        user = User.objects.create_user(
            email=None,
            custodial_did="did:key:z6MkValidPersonaFields",
            is_sovereign=True,
            account_tier="sovereign",
            nostr_pubkey_hex=SAMPLE_NOSTR_PUBKEY.upper(),
            derivation_level=2,
        )
        user.refresh_from_db()
        self.assertEqual(user.nostr_pubkey_hex, SAMPLE_NOSTR_PUBKEY)
        self.assertEqual(user.derivation_level, 2)

        with self.assertRaises(ValidationError):
            User.objects.create_user(
                email=None,
                custodial_did="did:key:z6MkLevelZeroForbidden",
                derivation_level=0,
            )

        with self.assertRaises(ValidationError):
            User.objects.create_user(
                email=None,
                custodial_did="did:key:z6MkLevelFiveForbidden",
                derivation_level=5,
            )

        with self.assertRaises(ValidationError):
            User.objects.create_user(
                email=None,
                custodial_did="did:key:z6MkBadHexPubkey",
                nostr_pubkey_hex="not-valid-hex",
            )

    def test_oidc_id_token_and_userinfo_emit_nostr_pubkey_and_derivation_level(self) -> None:
        user = User.objects.create_user(
            email="sovereign_nostr@iyou.me",
            custodial_did="did:key:z6MkOidcNostrClaimsUser",
            is_sovereign=True,
            account_tier="sovereign",
            email_verified=True,
            nostr_pubkey_hex=SAMPLE_NOSTR_PUBKEY,
            derivation_level=3,
        )

        id_claims = custom_id_token_claims({}, user)
        self.assertEqual(id_claims["nostr_pubkey_hex"], SAMPLE_NOSTR_PUBKEY)
        self.assertEqual(id_claims["derivation_level"], 3)
        self.assertEqual(id_claims["sub"], user.custodial_did)
        self.assertEqual(id_claims["did_method"], "key")
        self.assertEqual(id_claims["account_tier"], "sovereign")

        ui_claims = custom_userinfo_claims({}, user)
        self.assertEqual(ui_claims["nostr_pubkey_hex"], SAMPLE_NOSTR_PUBKEY)
        self.assertEqual(ui_claims["derivation_level"], 3)

        token = Token.objects.create(
            user=user,
            client=self.oidc_client,
            expires_at=timezone.now() + timedelta(hours=1),
            scope=["openid", "profile", "email"],
            access_token="rfc007-userinfo-token-sovereign",
            id_token={"sub": user.custodial_did},
        )
        resp = self.client.get(
            "/openid/userinfo/",
            HTTP_AUTHORIZATION=f"Bearer {token.access_token}",
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["sub"], user.custodial_did)
        self.assertEqual(body["nostr_pubkey_hex"], SAMPLE_NOSTR_PUBKEY)
        self.assertEqual(body["derivation_level"], 3)

    def test_oidc_id_token_and_userinfo_omit_fields_when_unset_for_managed_user(self) -> None:
        managed = User.objects.create_user(
            email="managed_clean@iyou.me",
            custodial_did="did:web:iyou.me:user:11111111-1111-4111-8111-111111111111",
            is_sovereign=False,
            account_tier="managed_free",
            email_verified=True,
        )

        id_claims = custom_id_token_claims({}, managed)
        self.assertNotIn("nostr_pubkey_hex", id_claims)
        self.assertNotIn("derivation_level", id_claims)
        self.assertEqual(id_claims["account_tier"], "managed_free")

        ui_claims = custom_userinfo_claims({}, managed)
        self.assertNotIn("nostr_pubkey_hex", ui_claims)
        self.assertNotIn("derivation_level", ui_claims)

        token = Token.objects.create(
            user=managed,
            client=self.oidc_client,
            expires_at=timezone.now() + timedelta(hours=1),
            scope=["openid", "profile", "email"],
            access_token="rfc007-userinfo-token-managed",
            id_token={"sub": managed.custodial_did},
        )
        resp = self.client.get(
            "/openid/userinfo/",
            HTTP_AUTHORIZATION=f"Bearer {token.access_token}",
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertNotIn("nostr_pubkey_hex", body)
        self.assertNotIn("derivation_level", body)
        self.assertEqual(body["email"], "managed_clean@iyou.me")


@override_settings(SYSTEM_GATE_ENABLED=False)
class SovereignVerificationPersonaIngestionTests(TestCase):
    def setUp(self) -> None:
        self.client = Client()
        self.priv = ed25519.Ed25519PrivateKey.generate()
        pub_bytes = self.priv.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        self.holder_did = _make_did(pub_bytes)

    def test_verify_signature_backwards_compatible_defaults_l1_and_omits_nostr(self) -> None:
        challenge = "rfc007-desktop-compat-01"
        cache.set(challenge, json.dumps({"status": "pending", "did": None}), timeout=300)
        vp = _sign_vp(self.priv, self.holder_did, challenge)

        resp = self.client.post(
            reverse("auth_bridge:verify_signature"),
            data=json.dumps({"verifiable_presentation": vp, "challenge": challenge}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json().get("success"))

        user = User.objects.get(custodial_did=self.holder_did)
        self.assertEqual(user.nostr_pubkey_hex, "")
        self.assertEqual(user.derivation_level, 1)

    def test_verify_signature_persists_nostr_pubkey_and_derivation_level(self) -> None:
        challenge = "rfc007-desktop-ingest-02"
        cache.set(challenge, json.dumps({"status": "pending", "did": None}), timeout=300)
        vp = _sign_vp(self.priv, self.holder_did, challenge)

        resp = self.client.post(
            reverse("auth_bridge:verify_signature"),
            data=json.dumps(
                {
                    "verifiable_presentation": vp,
                    "challenge": challenge,
                    "nostr_pubkey_hex": f"  {SAMPLE_NOSTR_PUBKEY.upper()}  ",
                    "derivation_level": 2,
                }
            ),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json().get("success"))

        user = User.objects.get(custodial_did=self.holder_did)
        self.assertEqual(user.nostr_pubkey_hex, SAMPLE_NOSTR_PUBKEY)
        self.assertEqual(user.derivation_level, 2)

    def test_verify_signature_rejects_level_zero_air_gap_violation(self) -> None:
        challenge = "rfc007-desktop-l0-03"
        cache.set(challenge, json.dumps({"status": "pending", "did": None}), timeout=300)
        vp = _sign_vp(self.priv, self.holder_did, challenge)

        resp = self.client.post(
            reverse("auth_bridge:verify_signature"),
            data=json.dumps(
                {
                    "verifiable_presentation": vp,
                    "challenge": challenge,
                    "derivation_level": 0,
                }
            ),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["error"], "ERR_AIR_GAP_VIOLATION")
        self.assertFalse(User.objects.filter(custodial_did=self.holder_did).exists())

    def test_mobile_verify_and_poll_persist_metadata_and_reject_l0(self) -> None:
        l0_challenge = "rfc007-mobile-l0-01"
        cache.set(l0_challenge, json.dumps({"status": "pending", "did": None}), timeout=300)
        l0_vp = _sign_vp(
            self.priv,
            self.holder_did,
            l0_challenge,
            extra={"metadata": {"derivation_level": 0}},
        )
        l0_resp = self.client.post(
            reverse("auth_bridge:mobile_verify"),
            data=json.dumps({"verifiable_presentation": l0_vp, "challenge": l0_challenge}),
            content_type="application/json",
        )
        self.assertEqual(l0_resp.status_code, 400)
        self.assertEqual(l0_resp.json()["error"], "ERR_AIR_GAP_VIOLATION")

        ok_challenge = "rfc007-mobile-ok-02"
        cache.set(ok_challenge, json.dumps({"status": "pending", "did": None}), timeout=300)
        ok_vp = _sign_vp(self.priv, self.holder_did, ok_challenge)
        solve_resp = self.client.post(
            reverse("auth_bridge:mobile_verify"),
            data=json.dumps(
                {
                    "verifiable_presentation": ok_vp,
                    "challenge": ok_challenge,
                    "nostr_pubkey_hex": SAMPLE_NOSTR_PUBKEY,
                    "derivation_level": 4,
                }
            ),
            content_type="application/json",
        )
        self.assertEqual(solve_resp.status_code, 200)
        self.assertTrue(solve_resp.json()["solved"])

        poll_resp = self.client.get(
            reverse("auth_bridge:challenge_status", kwargs={"challenge_id": ok_challenge})
        )
        self.assertEqual(poll_resp.status_code, 200)
        self.assertTrue(poll_resp.json()["solved"])

        user = User.objects.get(custodial_did=self.holder_did)
        self.assertEqual(user.nostr_pubkey_hex, SAMPLE_NOSTR_PUBKEY)
        self.assertEqual(user.derivation_level, 4)


class ApexWellKnownNostrJsonProxyTests(TestCase):
    def setUp(self) -> None:
        self.client = Client()

    @override_settings(IYOU_LINK_BASE_URL="https://link.iyou.me")
    @patch("auth_bridge.views.requests.get")
    def test_proxies_nip05_lookup_with_cors_and_cache_headers(self, mock_get: MagicMock) -> None:
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "names": {"alice": SAMPLE_NOSTR_PUBKEY},
            "relays": {SAMPLE_NOSTR_PUBKEY: ["wss://relay.iyou.me"]},
        }
        mock_get.return_value = mock_resp

        resp = self.client.get("/.well-known/nostr.json?name=alice")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["Access-Control-Allow-Origin"], "*")
        self.assertEqual(resp["Cache-Control"], "public, max-age=60")
        self.assertEqual(
            resp.json(),
            {
                "names": {"alice": SAMPLE_NOSTR_PUBKEY},
                "relays": {SAMPLE_NOSTR_PUBKEY: ["wss://relay.iyou.me"]},
            },
        )
        mock_get.assert_called_once_with(
            "https://link.iyou.me/.well-known/nostr.json",
            params={"name": "alice"},
            timeout=1.5,
            headers={"Accept": "application/json"},
        )

    @override_settings(IYOU_LINK_BASE_URL="https://link.iyou.me")
    @patch("auth_bridge.views.requests.get", side_effect=requests.Timeout("timed out"))
    def test_fails_open_with_empty_names_and_cors_on_timeout(self, mock_get: MagicMock) -> None:
        resp = self.client.get("/.well-known/nostr.json?name=alice")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["Access-Control-Allow-Origin"], "*")
        self.assertEqual(resp["Cache-Control"], "public, max-age=60")
        self.assertEqual(resp.json(), {"names": {}, "relays": {}})
        mock_get.assert_called_once()

    @override_settings(IYOU_LINK_BASE_URL="https://link.iyou.me")
    @patch("auth_bridge.views.requests.get")
    def test_fails_open_on_upstream_503(self, mock_get: MagicMock) -> None:
        mock_resp = MagicMock()
        mock_resp.status_code = 503
        mock_get.return_value = mock_resp

        resp = self.client.get("/.well-known/nostr.json")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["Access-Control-Allow-Origin"], "*")
        self.assertEqual(resp["Cache-Control"], "public, max-age=60")
        self.assertEqual(resp.json(), {"names": {}, "relays": {}})
        mock_get.assert_called_once_with(
            "https://link.iyou.me/.well-known/nostr.json",
            params=None,
            timeout=1.5,
            headers={"Accept": "application/json"},
        )


class DesktopHandshakePersonaForwardingTests(TestCase):
    def setUp(self) -> None:
        self.client = Client()

    def test_login_template_contains_persona_forwarding_guards(self) -> None:
        resp = self.client.get(reverse("auth_bridge:login"))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode("utf-8")

        self.assertIn("type: 'get_profile'", html)
        self.assertIn("data.type === 'profile_sync'", html)
        self.assertIn("/^[0-9a-f]{64}$/", html)
        self.assertIn("if (parsed < 1 || parsed > 4) return null;", html)
        self.assertIn("if (!profileDid || !vpHolder || profileDid !== vpHolder)", html)
        self.assertIn("payload.nostr_pubkey_hex = nostrPubkeyHex;", html)
        self.assertIn("payload.derivation_level = derivationLevel;", html)
        self.assertIn("const verifyPayload = buildVerifyPayload(vpData, personaMeta);", html)

    def test_login_js_persona_helpers_enforce_holder_match_and_block_l0(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node executable not available")

        resp = self.client.get(reverse("auth_bridge:login"))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode("utf-8")

        start_idx = html.index("function normalizeNostrPubkeyHex(value)")
        end_idx = html.index("function signWithIYouHome()")
        helpers_src = html[start_idx:end_idx]

        harness = (
            "let currentChallenge = 'chal-phase4b';\n"
            "let currentNextUrl = '/dashboard';\n"
            + helpers_src
            + "\n"
            + f"const PUB = '{SAMPLE_NOSTR_PUBKEY}';\n"
            + "const results = {\n"
            + "  matched: buildVerifyPayload(\n"
            + "    { holder: 'did:key:z6MkMatch' },\n"
            + "    extractPersonaMetadata({ type: 'profile_sync', profile: { did: 'did:key:z6MkMatch', nostr_pubkey_hex: ' ' + PUB.toUpperCase() + ' ', level: 2 } })\n"
            + "  ),\n"
            + "  mismatched: buildVerifyPayload(\n"
            + "    { holder: 'did:key:z6MkHolderA' },\n"
            + "    extractPersonaMetadata({ type: 'profile_sync', did: 'did:key:z6MkHolderB', nostr_pubkey_hex: PUB, derivation_level: 3 })\n"
            + "  ),\n"
            + "  levelZero: buildVerifyPayload(\n"
            + "    { holder: 'did:key:z6MkZero' },\n"
            + "    extractPersonaMetadata({ type: 'profile_sync', did: 'did:key:z6MkZero', nostr_pubkey_hex: PUB, level: 0 })\n"
            + "  ),\n"
            + "  levelOutOfRange: buildVerifyPayload(\n"
            + "    { holder: 'did:key:z6MkFive' },\n"
            + "    extractPersonaMetadata({ type: 'profile_sync', did: 'did:key:z6MkFive', nostr_pubkey_hex: 'not-hex', derivation_level: 5 })\n"
            + "  ),\n"
            + "  legacyNoProfile: buildVerifyPayload({ holder: 'did:key:z6MkLegacy' }, null),\n"
            + "};\n"
            + "process.stdout.write(JSON.stringify(results));\n"
        )

        proc = subprocess.run(
            [node_bin, "-e", harness],
            capture_output=True,
            text=True,
            check=True,
        )
        results = json.loads(proc.stdout)

        self.assertEqual(results["matched"]["nostr_pubkey_hex"], SAMPLE_NOSTR_PUBKEY)
        self.assertEqual(results["matched"]["derivation_level"], 2)

        self.assertNotIn("nostr_pubkey_hex", results["mismatched"])
        self.assertNotIn("derivation_level", results["mismatched"])

        self.assertEqual(results["levelZero"]["nostr_pubkey_hex"], SAMPLE_NOSTR_PUBKEY)
        self.assertNotIn("derivation_level", results["levelZero"])

        self.assertNotIn("nostr_pubkey_hex", results["levelOutOfRange"])
        self.assertNotIn("derivation_level", results["levelOutOfRange"])

        self.assertNotIn("nostr_pubkey_hex", results["legacyNoProfile"])
        self.assertNotIn("derivation_level", results["legacyNoProfile"])
        self.assertEqual(results["legacyNoProfile"]["challenge"], "chal-phase4b")
