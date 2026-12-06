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

from django.conf import settings
from django.contrib.auth import get_user_model
from django.template.loader import render_to_string
from django.test import RequestFactory, TestCase, override_settings

from apps.core.context_processors import ecosystem_releases

User = get_user_model()


class EcosystemReleasesContextProcessorTest(TestCase):

    def setUp(self):
        self.rf = RequestFactory()

    def test_ecosystem_releases_values(self):
        request = self.rf.get("/")
        data = ecosystem_releases(request)
        self.assertEqual(data["IYOU_HOME_GITHUB_REPO"], "https://github.com/Code-Barn/iyou_home")
        self.assertEqual(data["IYOU_HOME_FALLBACK_TAG"], "v0.2.19")

    def test_context_processor_registered_in_settings(self):
        cp_list = settings.TEMPLATES[0]["OPTIONS"]["context_processors"]
        self.assertIn("apps.core.context_processors.ecosystem_releases", cp_list)

    def test_download_modal_hydration_fallback(self):
        admin = User.objects.create_user(
            email="modal_test_user@iyou.me",
            custodial_did="did:key:test-modal-admin",
        )
        request = self.rf.get("/auth/login/")
        request.user = admin

        with override_settings(ADMIN_DID="did:key:test-modal-admin"):
            html = render_to_string(
                "auth_bridge/_download_modal.html",
                context={},
                request=request,
            )

        self.assertNotIn("Early Access Key Required", html)
        self.assertNotIn("IYOUWINEXEHASH", html)
        self.assertNotIn("QmYourWindowsExeHash", html)
        self.assertNotIn("IYOUMACARMHASH", html)
        self.assertNotIn("QmYourMacArmHash", html)

        self.assertIn('id="dl-windows-exe"', html)
        self.assertIn('id="dl-macos-dmg"', html)
        self.assertIn('id="dl-linux-deb"', html)
        self.assertIn('id="dl-linux-appimage"', html)
        self.assertIn('id="dl-linux-rpm"', html)
        self.assertIn('id="dl-bittorrent"', html)
        self.assertIn('id="dl-magnet"', html)
        self.assertIn('id="dl-ipfs"', html)

        self.assertIn(
            "https://github.com/Code-Barn/iyou_home/releases/download/v0.2.19/iyou-home_0.2.19_x64-setup.exe",
            html,
        )
        self.assertIn(
            "https://github.com/Code-Barn/iyou_home/releases/download/v0.2.19/iyou-home_0.2.19_x64.dmg",
            html,
        )
        self.assertIn(
            "https://github.com/Code-Barn/iyou_home/releases/download/v0.2.19/iyou-home_0.2.19_amd64.deb",
            html,
        )
        self.assertIn(
            "https://github.com/Code-Barn/iyou_home/releases/download/v0.2.19/iyou-home_0.2.19_amd64.AppImage",
            html,
        )
        self.assertIn(
            "https://github.com/Code-Barn/iyou_home/releases/download/v0.2.19/iyou-home-0.2.19-1.x86_64.rpm",
            html,
        )
        self.assertIn(
            "https://github.com/Code-Barn/iyou_home/releases/download/v0.2.19/iyou-home_0.2.19.torrent",
            html,
        )
        self.assertIn(
            "https://ipfs.io/ipfs/QmcBiR9iL3LwQrYHJrk675iifBxvnM2kdCHrSsr5v5bJfh/", html
        )
        self.assertIn("6ce8f366f83575a485a88a131bbb67d00c9ddee8", html)

        expected_sha256 = {
            "iyou-home_0.2.19_x64-setup.exe": (
                "b9fd60312d93d6cb32c87f54343215cf115676ee9e4b23a2caef7f6b9e0548bb"
            ),
            "iyou-home_0.2.19_x64.dmg": (
                "0e2aca447a944e2451b0f582f475790ef1b76afa33b2e5219df7980900f2bd1f"
            ),
            "iyou-home_0.2.19_amd64.deb": (
                "c7aa9da7afdf03fbdc7a514f4688b30347009ab8ec150def8ecdad9aa466e6be"
            ),
            "iyou-home_0.2.19_amd64.AppImage": (
                "3bbcfe3825cc5b8dc51be0cba445b274d20b934fb2462f8f4627241e202da7c0"
            ),
        }
        for asset, digest in expected_sha256.items():
            with self.subTest(asset=asset):
                self.assertIn(digest, html)
