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
        self.assertEqual(data["IYOU_HOME_FALLBACK_TAG"], "v0.2.22")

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
            "https://github.com/Code-Barn/iyou_home/releases/download/v0.2.22/iyou-home_0.2.22_x64-setup.exe",
            html,
        )
        self.assertIn(
            "https://github.com/Code-Barn/iyou_home/releases/download/v0.2.22/iyou-home_0.2.22_x64.dmg",
            html,
        )
        self.assertIn(
            "https://github.com/Code-Barn/iyou_home/releases/download/v0.2.22/iyou-home_0.2.22_amd64.deb",
            html,
        )
        self.assertIn(
            "https://github.com/Code-Barn/iyou_home/releases/download/v0.2.22/iyou-home_0.2.22_amd64.AppImage",
            html,
        )
        self.assertIn(
            "https://github.com/Code-Barn/iyou_home/releases/download/v0.2.22/iyou-home-0.2.22-1.x86_64.rpm",
            html,
        )
        self.assertIn(
            "https://github.com/Code-Barn/iyou_home/releases/download/v0.2.22/iyou-home_0.2.22.torrent",
            html,
        )
        self.assertIn(
            "https://ipfs.io/ipfs/QmdqE8DJTqkzARTomDVsNgw7vY78nveomCG6sG6E8BPhgw/", html
        )
        self.assertIn("81c9ca1d8572fcbb8a5f18e4ee9576bc03f8a3c4", html)

        expected_sha256 = {
            "iyou-home_0.2.22_x64-setup.exe": (
                "02bd5119878ecf28b988aecf1eec31c13b76ebc41fa72dfe7aa55cc107e29d3b"
            ),
            "iyou-home_0.2.22_x64.dmg": (
                "d01dde34ea4f7ecf2005731b3951ab50169dfabbcd1b5a13ebc509a48a7f9998"
            ),
            "iyou-home_0.2.22_amd64.deb": (
                "c645a33665362fd18f901a29d00b120820fb27c8dc939f51cb1eeb96e0c3a47c"
            ),
            "iyou-home_0.2.22_amd64.AppImage": (
                "7bb008fc26b8c0aa55f5febbf42ad2cf9e8970d19b3e9886c216fedc86968d93"
            ),
        }
        for asset, digest in expected_sha256.items():
            with self.subTest(asset=asset):
                self.assertIn(digest, html)
