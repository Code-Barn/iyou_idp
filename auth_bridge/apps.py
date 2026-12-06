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

from typing import Any

from django.apps import AppConfig
from django.conf import settings
from django.core import checks
from django.core.checks import Tags, register
from django.db.models.signals import post_migrate


@register(Tags.security)
def check_emergency_bypass_guard(app_configs: Any = None, **kwargs: Any) -> list[checks.CheckMessage]:
    if getattr(settings, "IDP_ALLOW_EMERGENCY_BYPASS", False) is True and not getattr(settings, "DEBUG", False):
        return [
            checks.Error(
                "IDP_ALLOW_EMERGENCY_BYPASS cannot be enabled when DEBUG=False.",
                id="auth_bridge.E001",
            )
        ]
    return []


def run_seed_clients(sender, **kwargs):
    from django.core.management import call_command
    try:
        call_command("seed_clients")
    except Exception as e:
        import logging
        logging.getLogger(__name__).warning(f"seed_clients post_migrate notice: {e}")


class AuthBridgeConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "auth_bridge"

    def ready(self):
        from django.contrib.auth.signals import user_logged_in, user_logged_out

        import auth_bridge.checks  # noqa: F401
        from auth_bridge.signals import mark_sso_hint_on_login, mark_sso_hint_on_logout

        post_migrate.connect(run_seed_clients, sender=self)
        user_logged_in.connect(mark_sso_hint_on_login, dispatch_uid="iyou_sso_hint_login")
        user_logged_out.connect(mark_sso_hint_on_logout, dispatch_uid="iyou_sso_hint_logout")
