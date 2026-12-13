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

import hashlib

from django.conf import settings
from django.http import HttpRequest, JsonResponse

from .resilient_cache import cache


def _client_ip(request: HttpRequest) -> str:
    if getattr(settings, "IDP_TRUST_X_FORWARDED_FOR", False):
        forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR", "")
        if forwarded_for:
            first_hop = forwarded_for.split(",")[0].strip()
            if first_hop:
                return first_hop
    return request.META.get("REMOTE_ADDR") or "unknown"


def throttle_exceeded(request: HttpRequest, scope: str, limit: int, window_seconds: int, *dims: str) -> bool:
    digest = hashlib.sha256(":".join(dims).encode("utf-8")).hexdigest()
    count = cache.claim_unit(f"rl:{scope}:{digest}", initial=0, timeout=window_seconds)
    return count is None or count > limit


def rate_limited_response(retry_after: int | None = None) -> JsonResponse:
    response = JsonResponse({"error": "rate_limited"}, status=429)
    if retry_after is not None:
        response["Retry-After"] = str(retry_after)
    return response


def record_otp_failure(cache_key_prefix: str, identifier: str, otp_cache_key: str, max_attempts: int = 5, ttl: int = 300) -> bool:
    digest = hashlib.sha256(identifier.encode("utf-8")).hexdigest()
    count = cache.claim_unit(f"{cache_key_prefix}:{digest}", initial=0, timeout=ttl)
    if count is None or count >= max_attempts:
        cache.delete(otp_cache_key)
        return True
    return False
