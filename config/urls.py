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

from django.contrib import admin
from django.urls import path, include
from auth_bridge.views import (
    LoginPageView,
    PkceTokenView,
    SovereignAuthorizeView,
    redeem_beta_invite,
    well_known_nostr_json,
)
from apps.core.views import (
    did_web_root_document,
    did_web_user_document,
    peer_instance_info,
)

urlpatterns = [
    path('', LoginPageView.as_view(), name='landing'),
    # Canonical invite landing. `iyou_home` publishes RFC-002 QR codes and
    # invite links as /airlock/?invite=<base64url_token>, so this must resolve
    # at the top level rather than under the /auth/ namespaced include.
    # Reuses redeem_beta_invite: a valid token redeems and redirects, anything
    # else renders the airlock form.
    path('airlock/', redeem_beta_invite, name='airlock'),
    path('admin/', admin.site.urls),
    # Peer instance capability descriptor (public JSON, no auth required)
    path('api/v1/instance/', peer_instance_info, name='peer_instance_info'),
    path('.well-known/did.json', did_web_root_document, name='did_web_root'),
    path('.well-known/nostr.json', well_known_nostr_json, name='well_known_nostr_json'),
    path('user/<uuid:user_uuid>/did.json', did_web_user_document, name='did_web_user'),
    # auth/ must come before openid/ to avoid any routing conflict
    path('auth/', include('auth_bridge.urls')),
    # Identity Graduation protocol (export + confirm) under the canonical API prefix
    path('api/v1/identity/', include('auth_bridge.urls_api')),
    # Intercept the token endpoint before the library's catch-all to enforce PKCE
    path('openid/token/', PkceTokenView.as_view(), name='pkce_token'),
    path('openid/token', PkceTokenView.as_view(), name='pkce_token_noslash'),
    # Intercept the authorize endpoint to bypass consent for trusted clients
    # Both slash variants MUST dispatch to SovereignAuthorizeView so the airlock
    # + legal gates cannot be bypassed via the oidc_provider library's own
    # no-trailing-slash '^authorize/?$' pattern falling through the include.
    path('openid/authorize/', SovereignAuthorizeView.as_view(), name='sovereign_authorize'),
    path('openid/authorize', SovereignAuthorizeView.as_view(), name='sovereign_authorize_noslash'),
    path('openid/', include('oidc_provider.urls', namespace='oidc_provider')),
    path('oauth/', include('oauth2_provider.urls', namespace='oauth2_provider')),
]
