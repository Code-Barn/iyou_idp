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

from django.core import mail
from django.test import Client, RequestFactory, TestCase, override_settings
from django.urls import reverse

from auth_bridge.models import User
from auth_bridge.resilient_cache import cache
from auth_bridge.throttles import _client_ip, rate_limited_response, record_otp_failure, throttle_exceeded


class ThrottleHelperTest(TestCase):
    def setUp(self) -> None:
        cache.clear()
        self.factory = RequestFactory()

    def test_client_ip_ignores_forwarded_for_unless_trusted(self) -> None:
        request = self.factory.get("/", HTTP_X_FORWARDED_FOR="203.0.113.9, 10.0.0.1", REMOTE_ADDR="127.0.0.1")
        with override_settings(IDP_TRUST_X_FORWARDED_FOR=False):
            self.assertEqual(_client_ip(request), "127.0.0.1")
        with override_settings(IDP_TRUST_X_FORWARDED_FOR=True):
            self.assertEqual(_client_ip(request), "203.0.113.9")

    def test_throttle_exceeded_after_limit(self) -> None:
        request = self.factory.post("/")
        self.assertFalse(throttle_exceeded(request, "unit_scope", 2, 60, "dim"))
        self.assertFalse(throttle_exceeded(request, "unit_scope", 2, 60, "dim"))
        self.assertTrue(throttle_exceeded(request, "unit_scope", 2, 60, "dim"))

    def test_rate_limited_response(self) -> None:
        response = rate_limited_response(60)
        self.assertEqual(response.status_code, 429)
        self.assertEqual(json.loads(response.content), {"error": "rate_limited"})
        self.assertEqual(response["Retry-After"], "60")

    def test_record_otp_failure_deletes_otp_at_max_attempts(self) -> None:
        cache.set("email_otp:lockout@example.com", json.dumps({"otp": "123456"}), timeout=300)
        for _attempt in range(4):
            self.assertFalse(record_otp_failure("otp_fails", "lockout@example.com", "email_otp:lockout@example.com"))
            self.assertIsNotNone(cache.get("email_otp:lockout@example.com"))
        self.assertTrue(record_otp_failure("otp_fails", "lockout@example.com", "email_otp:lockout@example.com"))
        self.assertIsNone(cache.get("email_otp:lockout@example.com"))


@override_settings(
    EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
    DEFAULT_FROM_EMAIL="info@iyou.me",
    SYSTEM_GATE_ENABLED=False,
)
class EndpointThrottleTest(TestCase):
    def setUp(self) -> None:
        self.client = Client()
        cache.clear()
        mail.outbox.clear()

    def test_challenge_endpoint_rate_limited(self) -> None:
        url = reverse("auth_bridge:challenge")
        for _index in range(20):
            resp = self.client.post(url, data=json.dumps({}), content_type="application/json")
            self.assertEqual(resp.status_code, 200)
        resp = self.client.post(url, data=json.dumps({}), content_type="application/json")
        self.assertEqual(resp.status_code, 429)
        self.assertEqual(resp.json(), {"error": "rate_limited"})

    def test_email_challenge_rate_limited_and_mail_stops(self) -> None:
        url = reverse("auth_bridge:email_challenge")
        for _index in range(3):
            resp = self.client.post(
                url,
                data=json.dumps({"email": "limited@example.com"}),
                content_type="application/json",
            )
            self.assertEqual(resp.status_code, 200)
        self.assertEqual(len(mail.outbox), 3)
        resp = self.client.post(
            url,
            data=json.dumps({"email": "limited@example.com"}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 429)
        self.assertEqual(resp.json(), {"error": "rate_limited"})
        self.assertEqual(len(mail.outbox), 3)

    def test_verify_signature_per_challenge_rate_limited(self) -> None:
        challenge = "throttle-verify-challenge"
        cache.set(challenge, json.dumps({"status": "pending", "did": None}), timeout=300)
        url = reverse("auth_bridge:verify_signature")
        payload = json.dumps({"verifiable_presentation": {"type": []}, "challenge": challenge})
        for _index in range(5):
            resp = self.client.post(url, data=payload, content_type="application/json")
            self.assertNotEqual(resp.status_code, 429)
        resp = self.client.post(url, data=payload, content_type="application/json")
        self.assertEqual(resp.status_code, 429)
        self.assertEqual(resp.json(), {"error": "rate_limited"})

    def test_mobile_verify_per_challenge_rate_limited(self) -> None:
        challenge = "throttle-mobile-challenge"
        cache.set(challenge, json.dumps({"status": "pending", "did": None}), timeout=300)
        url = reverse("auth_bridge:mobile_verify")
        payload = json.dumps({"verifiable_presentation": {"type": []}, "challenge": challenge})
        for _index in range(5):
            resp = self.client.post(url, data=payload, content_type="application/json")
            self.assertNotEqual(resp.status_code, 429)
        resp = self.client.post(url, data=payload, content_type="application/json")
        self.assertEqual(resp.status_code, 429)
        self.assertEqual(resp.json(), {"error": "rate_limited"})

    def test_redeem_rate_limited(self) -> None:
        url = reverse("auth_bridge:gate_redeem")
        for _index in range(20):
            resp = self.client.post(url, {"invite_key": "not-a-real-key"})
            self.assertNotEqual(resp.status_code, 429)
        resp = self.client.post(url, {"invite_key": "not-a-real-key"})
        self.assertEqual(resp.status_code, 429)
        self.assertEqual(resp.json(), {"error": "rate_limited"})

    def test_passkey_authenticate_begin_rate_limited(self) -> None:
        url = reverse("auth_bridge:passkey_authenticate_begin")
        for _index in range(20):
            resp = self.client.post(url, data=json.dumps({}), content_type="application/json")
            self.assertEqual(resp.status_code, 200)
        resp = self.client.post(url, data=json.dumps({}), content_type="application/json")
        self.assertEqual(resp.status_code, 429)
        self.assertEqual(resp.json(), {"error": "rate_limited"})

    def test_admin_login_rate_limited(self) -> None:
        url = reverse("auth_bridge:admin_did_login")
        for _index in range(10):
            resp = self.client.post(url)
            self.assertEqual(resp.status_code, 200)
        resp = self.client.post(url)
        self.assertEqual(resp.status_code, 429)
        self.assertEqual(resp.json(), {"error": "rate_limited"})

    def test_email_locker_sender_rate_limited_and_mail_stops(self) -> None:
        user = User.objects.create_user(email="locker_throttle@example.com")
        self.client.force_login(user)
        url = reverse("auth_bridge:email_link_challenge")
        for _index in range(3):
            resp = self.client.post(
                url,
                data=json.dumps({"email": "locker-target@example.com"}),
                content_type="application/json",
            )
            self.assertEqual(resp.status_code, 200)
        self.assertEqual(len(mail.outbox), 3)
        resp = self.client.post(
            url,
            data=json.dumps({"email": "locker-target@example.com"}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 429)
        self.assertEqual(resp.json(), {"error": "rate_limited"})
        self.assertEqual(len(mail.outbox), 3)

    def test_email_otp_lockout_after_five_failures(self) -> None:
        email = "otp-lockout@example.com"
        cache.set(f"email_otp:{email}", json.dumps({"otp": "123456", "token": "tok"}), timeout=300)
        url = reverse("auth_bridge:email_verify")
        wrong = "999999"
        for _index in range(5):
            resp = self.client.post(
                url,
                data=json.dumps({"email": email, "otp": wrong}),
                content_type="application/json",
            )
            self.assertEqual(resp.status_code, 400)
        self.assertIsNone(cache.get(f"email_otp:{email}"))
        resp = self.client.post(
            url,
            data=json.dumps({"email": email, "otp": "123456"}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 400)
