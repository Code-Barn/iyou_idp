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
        self.assertEqual(data["IYOU_HOME_FALLBACK_TAG"], "v0.2.24")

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
            "https://github.com/Code-Barn/iyou_home/releases/download/v0.2.24/iyou-home_0.2.24_x64-setup.exe",
            html,
        )
        self.assertIn(
            "https://github.com/Code-Barn/iyou_home/releases/download/v0.2.24/iyou-home_0.2.24_x64.dmg",
            html,
        )
        self.assertIn(
            "https://github.com/Code-Barn/iyou_home/releases/download/v0.2.24/iyou-home_0.2.24_amd64.deb",
            html,
        )
        self.assertIn(
            "https://github.com/Code-Barn/iyou_home/releases/download/v0.2.24/iyou-home_0.2.24_amd64.AppImage",
            html,
        )
        self.assertIn(
            "https://github.com/Code-Barn/iyou_home/releases/download/v0.2.24/iyou-home-0.2.24-1.x86_64.rpm",
            html,
        )
        self.assertIn(
            "https://github.com/Code-Barn/iyou_home/releases/download/v0.2.24/iyou-home_0.2.24.torrent",
            html,
        )
        self.assertIn(
            "https://ipfs.io/ipfs/QmSKGABrEd6LkNQVFK7mQQ3u12niTXRowwafxR3WH8723b/", html
        )
        self.assertIn("1d16a8b827069723dee93d6e53afc6d46af78c79", html)

        expected_sha256 = {
            "iyou-home_0.2.24_x64-setup.exe": (
                "3f43aa3fc19fbba91befd97a65813a649dd4002c0bcaf9c0356fdc73731d2f31"
            ),
            "iyou-home_0.2.24_x64.dmg": (
                "a54151ad3723daa81e8aa671d175cbf037c7738683b55c27b1365d59fea97e98"
            ),
            "iyou-home_0.2.24_amd64.deb": (
                "33c2cf0ac057ecdd752e2e31ebfae2a20a6f321ea180269b060b4c840bfb1a08"
            ),
            "iyou-home_0.2.24_amd64.AppImage": (
                "61dd6e706ec9f73781bdfd15be071f96bc5f10d00fea6c75b5289535c2d86dfe"
            ),
        }
        for asset, digest in expected_sha256.items():
            with self.subTest(asset=asset):
                self.assertIn(digest, html)
