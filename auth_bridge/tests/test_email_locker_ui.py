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

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from oidc_provider.models import RSAKey as OIDCRSAKey

from auth_bridge.models import LinkedEmail, PasskeyCredential, User


@override_settings(SYSTEM_GATE_ENABLED=False)
class EmailLockerUITest(TestCase):
    def setUp(self) -> None:
        self.client = Client()
        rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = rsa_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        OIDCRSAKey.objects.create(key=pem.decode())

        self.user = User.objects.create_user(
            email="root_sovereign@iyou.me",
            email_verified=True,
            email_verified_at=timezone.now(),
            account_tier="sovereign",
        )
        self.user.is_sovereign = True
        self.user.save()

        self.other_user = User.objects.create_user(
            email="other_user@iyou.me",
            email_verified=True,
        )

        self.linked_1 = LinkedEmail.objects.create(
            user=self.user,
            email="corp_work@enterprise.com",
            label="work",
            is_public=False,
        )
        self.linked_2 = LinkedEmail.objects.create(
            user=self.user,
            email="pseudonym_alias@privacy.org",
            label="alias",
            is_public=True,
        )

        self.passkey = PasskeyCredential.objects.create(
            user=self.user,
            credential_id=b"test-credential-id-12345",
            public_key_cose=b"test-cose-key-bytes",
            sign_count=1,
            transports=["internal"],
        )

    def test_unauthenticated_user_access_renders_login(self) -> None:
        response = self.client.get(reverse("auth_bridge:login"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "auth_bridge/login.html")
        self.assertNotContains(response, "Protected Identity &amp; Email Locker")
        self.assertNotContains(response, "Hardware Passkeys (FIDO2 / WebAuthn)")

    def test_authenticated_user_access_renders_dashboard_with_context(self) -> None:
        self.client.force_login(self.user)
        response = self.client.get(reverse("auth_bridge:login"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "auth_bridge/authenticated_dashboard.html")

        self.assertEqual(response.context["primary_email"], self.user.email)
        self.assertEqual(response.context["custodial_did"], self.user.custodial_did)
        self.assertEqual(response.context["account_tier"], "sovereign")
        self.assertEqual(
            list(response.context["linked_emails"]),
            list(self.user.linked_emails.all().order_by("-verified_at")),
        )
        self.assertEqual(
            list(response.context["passkeys"]),
            list(self.user.passkeys.all().order_by("-created_at")),
        )

        content = response.content.decode("utf-8")
        self.assertIn("Protected Identity &amp; Email Locker", content)
        self.assertIn("Hardware Passkeys (FIDO2 / WebAuthn)", content)
        self.assertIn("Primary / Root", content)
        self.assertIn(self.user.email, content)
        self.assertIn("corp_work@enterprise.com", content)
        self.assertIn("pseudonym_alias@privacy.org", content)
        self.assertIn("Claim &amp; Lock Additional Email", content)
        self.assertIn("Register Device Passkey", content)
        self.assertNotIn("+ Register Device Passkey", content)
        self.assertIn(
            'id="register-passkey-btn"\n'
            '                        class="shrink-0 whitespace-nowrap inline-flex items-center justify-center gap-1.5 px-4 py-2 bg-indigo-50 hover:bg-indigo-100 text-indigo-700 rounded-xl text-xs font-semibold transition-colors border border-indigo-200 shadow-sm self-start sm:self-auto"',
            content,
        )
        self.assertIn("Export W3C Credential", content)
        self.assertIn('id="email-consolidation-guidance"', content)
        self.assertIn("Have an earlier email or OAuth account?", content)
        self.assertIn(
            "Passkeys unlock your browser sessions across *.iyou.me without needing to open iyou_home.",
            content,
        )
        self.assertIn('id="claim-email-label"', content)
        self.assertIn('id="merge-warning-text"', content)

    def test_landing_route_renders_dashboard_for_authenticated_user(self) -> None:
        self.client.force_login(self.user)
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "auth_bridge/authenticated_dashboard.html")
        self.assertEqual(response.context["primary_email"], self.user.email)

    def test_toggle_linked_email_public_status_patch(self) -> None:
        self.client.force_login(self.user)
        url = reverse("auth_bridge:email_link_remove", kwargs={"id": self.linked_1.id})
        response = self.client.patch(
            url,
            data=json.dumps({"is_public": True}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertTrue(data["success"])
        self.assertTrue(data["is_public"])

        self.linked_1.refresh_from_db()
        self.assertTrue(self.linked_1.is_public)

    def test_toggle_linked_email_public_status_post(self) -> None:
        self.client.force_login(self.user)
        url = reverse("auth_bridge:email_link_remove", kwargs={"id": self.linked_2.id})
        response = self.client.post(
            url,
            data=json.dumps({"is_public": False}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertTrue(data["success"])
        self.assertFalse(data["is_public"])

        self.linked_2.refresh_from_db()
        self.assertFalse(self.linked_2.is_public)

    def test_toggle_linked_email_forbidden_for_other_user(self) -> None:
        self.client.force_login(self.other_user)
        url = reverse("auth_bridge:email_link_remove", kwargs={"id": self.linked_1.id})
        response = self.client.patch(
            url,
            data=json.dumps({"is_public": True}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 404)

    def test_toggle_linked_email_unauthenticated_rejected(self) -> None:
        url = reverse("auth_bridge:email_link_remove", kwargs={"id": self.linked_1.id})
        response = self.client.patch(
            url,
            data=json.dumps({"is_public": True}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 401)

    def test_export_linked_email_vc_endpoint(self) -> None:
        self.client.force_login(self.user)
        url = reverse("auth_bridge:email_link_vc", kwargs={"id": self.linked_1.id})
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertTrue(data["success"])
        self.assertIn("vc", data)
        self.assertEqual(data["vc"]["credentialSubject"]["email"], self.linked_1.email)
        self.assertEqual(data["vc"]["credentialSubject"]["id"], self.user.custodial_did)

    def test_export_primary_email_vc_endpoint(self) -> None:
        self.client.force_login(self.user)
        url = reverse("auth_bridge:email_link_credential")
        response = self.client.get(f"{url}?email={self.user.email}")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertTrue(data["success"])
        self.assertIn("vc", data)
        self.assertEqual(data["vc"]["credentialSubject"]["email"], self.user.email)
        self.assertEqual(data["vc"]["credentialSubject"]["label"], "primary")

    def test_export_vc_not_found_for_unrelated_email(self) -> None:
        self.client.force_login(self.user)
        url = reverse("auth_bridge:email_link_credential")
        response = self.client.get(f"{url}?email=unknown_address@random.com")
        self.assertEqual(response.status_code, 404)

    def test_export_vc_unauthenticated_rejected(self) -> None:
        url = reverse("auth_bridge:email_link_credential")
        response = self.client.get(url)
        self.assertEqual(response.status_code, 401)

    def test_custom_userinfo_claims_includes_public_emails(self) -> None:
        from auth_bridge.views import custom_userinfo_claims

        claims = custom_userinfo_claims({}, self.user)
        self.assertIn("public_emails", claims)
        self.assertEqual(
            claims["public_emails"],
            [{"email": "pseudonym_alias@privacy.org", "label": "alias"}],
        )

        self.linked_1.is_public = True
        self.linked_1.save()

        updated_claims = custom_userinfo_claims({}, self.user)
        self.assertEqual(len(updated_claims["public_emails"]), 2)
        emails = [item["email"] for item in updated_claims["public_emails"]]
        self.assertIn("corp_work@enterprise.com", emails)
        self.assertIn("pseudonym_alias@privacy.org", emails)

    def test_unclaimed_did_key_dashboard_renders_claim_cta_and_wun_link(self) -> None:
        did_key_user = User.objects.create_user(
            email=None,
            custodial_did="did:key:z6MkDashboardUnclaimedPrimary",
            account_tier="sovereign",
        )
        did_key_user.is_sovereign = True
        did_key_user.save()

        self.client.force_login(did_key_user)
        response = self.client.get(reverse("auth_bridge:login"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "auth_bridge/authenticated_dashboard.html")
        self.assertEqual(response.context["primary_email"], None)

        content = response.content.decode("utf-8")
        self.assertIn("SOVEREIGN", content)
        self.assertNotIn("MANAGED FREE", content)
        self.assertIn("Not claimed", content)
        self.assertNotIn(">None<", content)
        self.assertIn('id="claim-primary-email-btn"', content)
        self.assertIn("Claim Primary Email", content)
        self.assertNotIn('id="primary-export-vc-btn"', content)
        self.assertIn("Enter iyou_wun", content)
        self.assertIn('target="_blank" rel="noopener noreferrer"', content)
        self.assertIn("open-download-modal", content)
        self.assertIn("open-mobile-download-modal", content)

    def test_login_page_uses_rfc007_custody_tier_labels(self) -> None:
        response = self.client.get(reverse("auth_bridge:login"))
        self.assertEqual(response.status_code, 200)
        content = response.content.decode("utf-8")

        self.assertIn("Account, OIDC Identity &amp; Verified Emails", content)
        self.assertIn("T3 Desktop Sovereign", content)
        self.assertIn("T2 Mobile Sovereign", content)
        self.assertIn("T1 Managed (did:web)", content)
        for forbidden in (
            "Level 1 Managed",
            "Level 2 Sovereign",
            "Central Vault",
            "Identity Vault",
            "Full Sovereignty",
            "Community Self-Signing",
            "Managed Convenience",
        ):
            self.assertNotIn(forbidden, content)

    def test_dashboard_displays_t1_managed_and_sovereign_rfc007_status(self) -> None:
        self.client.force_login(self.other_user)
        managed_resp = self.client.get(reverse("auth_bridge:login"))
        self.assertEqual(managed_resp.status_code, 200)
        managed_html = managed_resp.content.decode("utf-8")
        self.assertIn("Account, OIDC Identity &amp; Verified Emails", managed_html)
        self.assertIn("T1 Managed (did:web)", managed_html)
        self.assertNotIn("MANAGED FREE", managed_html)
        self.assertNotIn("Vault key material", managed_html)
        self.assertNotIn('id="account-identity-status"', managed_html)

        sample_pubkey = "a" * 64
        sovereign_user = User.objects.create_user(
            email="rfc007_sovereign@iyou.me",
            custodial_did="did:key:z6MkRfc007DashboardStatus",
            account_tier="sovereign",
            is_sovereign=True,
            derivation_level=1,
            nostr_pubkey_hex=sample_pubkey,
        )
        self.client.force_login(sovereign_user)
        session = self.client.session
        session["auth_method"] = "did:websocket"
        session.save()

        desktop_resp = self.client.get(reverse("auth_bridge:login"))
        self.assertEqual(desktop_resp.status_code, 200)
        desktop_html = desktop_resp.content.decode("utf-8")
        self.assertEqual(desktop_resp.context["custody_tier_label"], "T3 Desktop Sovereign")
        self.assertIn("T3 DESKTOP SOVEREIGN", desktop_html)
        self.assertIn('id="account-identity-status"', desktop_html)
        self.assertIn("Sovereign · L1", desktop_html)
        self.assertIn("Nostr linked", desktop_html)
        self.assertIn("aaaaaaaa…aaaaaa", desktop_html)
        self.assertNotIn("Vault key material", desktop_html)

        session = self.client.session
        session["auth_method"] = "did:oob_qr"
        session.save()
        mobile_resp = self.client.get(reverse("auth_bridge:login"))
        self.assertEqual(mobile_resp.status_code, 200)
        mobile_html = mobile_resp.content.decode("utf-8")
        self.assertEqual(mobile_resp.context["custody_tier_label"], "T2 Mobile Sovereign")
        self.assertIn("T2 MOBILE SOVEREIGN", mobile_html)

    def test_dashboard_shows_sovereign_backup_roadsign_only_for_sovereign_users(self) -> None:
        roadsign = (
            "Zero-custody reminder: iyou.me never stores your private keys. "
            "Keep an encrypted .iyoubackup or paper seed phrase in iyou_home or iyou_mobile "
            "so you never lose access if a device is wiped."
        )
        self.client.force_login(self.other_user)
        managed_resp = self.client.get(reverse("auth_bridge:login"))
        self.assertEqual(managed_resp.status_code, 200)
        self.assertNotContains(managed_resp, roadsign)
        self.assertNotContains(managed_resp, 'id="sovereign-backup-roadsign"')

        self.client.force_login(self.user)
        sovereign_resp = self.client.get(reverse("auth_bridge:login"))
        self.assertEqual(sovereign_resp.status_code, 200)
        self.assertContains(sovereign_resp, roadsign)
        self.assertContains(sovereign_resp, 'id="sovereign-backup-roadsign"')
