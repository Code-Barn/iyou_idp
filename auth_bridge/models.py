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

import re
import uuid
from typing import Any

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models
from django.contrib.auth.models import AbstractBaseUser, BaseUserManager, PermissionsMixin
from django.utils import timezone

from apps.core.dids import managed_user_did

NOSTR_PUBKEY_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
VALID_DERIVATION_LEVELS = frozenset({1, 2, 3, 4})


def normalize_nostr_pubkey_hex(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower()
    if NOSTR_PUBKEY_HEX_RE.fullmatch(normalized):
        return normalized
    return None


def validate_derivation_level(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        try:
            parsed = int(stripped)
        except ValueError:
            return None
    elif isinstance(value, int):
        parsed = value
    else:
        return None
    if parsed == 0:
        raise ValidationError("ERR_AIR_GAP_VIOLATION: Level 0 derivation_level is prohibited.")
    if parsed in VALID_DERIVATION_LEVELS:
        return parsed
    return None


class SovereignUserManager(BaseUserManager):
    def create_user(self, email=None, password=None, **extra_fields):
        if email and isinstance(email, str) and email.strip():
            email = self.normalize_email(email.strip())
        else:
            email = None

        user_uuid = uuid.uuid4()
        extra_fields.setdefault("custodial_did", managed_user_did())
        extra_fields.setdefault("account_tier", "managed_free")

        user = self.model(id=user_uuid, email=email, **extra_fields)
        if password:
            user.set_password(password)
        else:
            user.set_unusable_password()
        user.save(using=self._db)
        return user

    def create_superuser(self, email, password=None, **extra_fields):
        if not email:
            raise ValueError("Superusers must have an email address.")
        extra_fields.setdefault("is_staff", True)
        extra_fields.setdefault("is_superuser", True)
        extra_fields.setdefault("account_tier", "managed_premium")
        return self.create_user(email, password, **extra_fields)


class User(AbstractBaseUser, PermissionsMixin):
    ACCOUNT_TIERS = [
        ("managed_free", "Managed Free (Ad-Supported)"),
        ("managed_premium", "Managed Premium ($5/mo Subscription)"),
        ("sovereign", "Fully Sovereign (Graduated via iyou_home)"),
    ]

    AGE_BRACKET_CHOICES = [
        ("U14", "Under 14"),
        ("U14-U18", "14-17"),
        ("ADULT", "18+"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    email = models.EmailField(unique=True, db_index=True, blank=True, null=True)
    custodial_did = models.CharField(max_length=255, unique=True, db_index=True)
    graduated_from_did = models.CharField(max_length=255, null=True, blank=True, db_index=True)
    nostr_pubkey_hex = models.CharField(max_length=64, blank=True, default="", db_index=True)
    derivation_level = models.PositiveSmallIntegerField(null=True, blank=True)
    account_tier = models.CharField(max_length=20, choices=ACCOUNT_TIERS, default="managed_free")
    is_sovereign = models.BooleanField(default=False)
    email_verified = models.BooleanField(default=False)
    email_verified_at = models.DateTimeField(null=True, blank=True)
    show_legal_disclaimer = models.BooleanField(default=True)
    disclaimer_acknowledged_at = models.DateTimeField(null=True, blank=True)
    age_bracket = models.CharField(
        max_length=16,
        choices=AGE_BRACKET_CHOICES,
        null=True,
        blank=True,
        db_index=True,
    )
    age_bracket_established_at = models.DateTimeField(null=True, blank=True)
    parent_guardian_did = models.CharField(max_length=255, null=True, blank=True, db_index=True)
    merged_into = models.ForeignKey(
        "self",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="absorbed_accounts",
        help_text="Pointer to the master account if this identity was consolidated.",
    )

    is_active = models.BooleanField(default=True)
    is_staff = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = SovereignUserManager()

    USERNAME_FIELD = "email"
    REQUIRED_FIELDS = []

    def clean(self):
        super().clean()
        if self.email == "" or (isinstance(self.email, str) and not self.email.strip()):
            self.email = None
        if self.nostr_pubkey_hex:
            normalized_pubkey = normalize_nostr_pubkey_hex(self.nostr_pubkey_hex)
            if normalized_pubkey is None:
                raise ValidationError(
                    {"nostr_pubkey_hex": "Must be a 64-character lowercase hex Secp256k1 public key."}
                )
            self.nostr_pubkey_hex = normalized_pubkey
        if self.derivation_level is not None:
            if isinstance(self.derivation_level, bool) or self.derivation_level not in VALID_DERIVATION_LEVELS:
                raise ValidationError(
                    {"derivation_level": "Must be an integer between 1 and 4 (Level 0 is prohibited)."}
                )

    def save(self, *args, **kwargs):
        if self.email == "" or (isinstance(self.email, str) and not self.email.strip()):
            self.email = None
        if self.nostr_pubkey_hex:
            normalized_pubkey = normalize_nostr_pubkey_hex(self.nostr_pubkey_hex)
            if normalized_pubkey is None:
                raise ValidationError("nostr_pubkey_hex must be a 64-character lowercase hex string.")
            self.nostr_pubkey_hex = normalized_pubkey
        if self.derivation_level is not None:
            if isinstance(self.derivation_level, bool) or self.derivation_level not in VALID_DERIVATION_LEVELS:
                raise ValidationError("derivation_level must be an integer between 1 and 4.")
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.email} ({self.account_tier})"

    @property
    def date_joined(self):
        return self.created_at


class FederatedIdentity(models.Model):
    PROVIDERS = [
        ("github", "GitHub"),
        ("google", "Google"),
        ("apple", "Apple"),
    ]

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="federated_identities")
    provider = models.CharField(max_length=15, choices=PROVIDERS)
    provider_user_id = models.CharField(max_length=255, db_index=True)
    linked_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ("provider", "provider_user_id")

    def __str__(self):
        return f"{self.provider.upper()} link -> {self.user.email}"


class PasskeyCredential(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="passkeys",
    )
    credential_id = models.BinaryField(unique=True)
    public_key_cose = models.BinaryField()
    sign_count = models.PositiveIntegerField(default=0)
    transports = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return f"Passkey({bytes(self.credential_id).hex()[:16]}… -> {self.user.custodial_did})"


class SovereignInfrastructureLease(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="infra_lease",
    )
    is_active = models.BooleanField(default=False)
    pinning_quota_bytes = models.BigIntegerField(default=10737418240)
    billing_token_hash = models.CharField(max_length=64, blank=True, null=True)
    expires_at = models.DateTimeField()
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    @property
    def is_lease_valid(self):
        return self.is_active and self.expires_at > timezone.now()

    def __str__(self):
        return f"Lease({self.user.email}) active={self.is_active}"


class IssuedCredential(models.Model):
    """
    Issued Zero-PII Age-Bracket Verifiable Credential registry (DEP-104).
    Tracks issued credentials, subject leaf DIDs, and parent revocation state
    (including kind:9112 RevocationTickets).
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    subject_did = models.CharField(max_length=255, db_index=True)
    issuer_did = models.CharField(max_length=255, db_index=True)
    bracket = models.CharField(max_length=32, default="U14")
    wot_distance = models.PositiveIntegerField(default=1)
    raw_vc = models.JSONField(default=dict)
    issued_at = models.BigIntegerField(null=True, blank=True)
    expires_at = models.BigIntegerField(null=True, blank=True)
    revoked = models.BooleanField(default=False, db_index=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revocation_ticket = models.JSONField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Issued Credential"
        verbose_name_plural = "Issued Credentials"

    def __str__(self):
        return f"IssuedCredential({self.subject_did} [{self.bracket}] revoked={self.revoked})"

    @property
    def is_expired(self) -> bool:
        if self.expires_at is not None:
            return self.expires_at <= int(timezone.now().timestamp())
        return False


class LinkedEmail(models.Model):
    LABEL_CHOICES = [
        ("personal", "Personal"),
        ("work", "Work"),
        ("alias", "Alias"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="linked_emails",
    )
    email = models.EmailField(unique=True, db_index=True)
    label = models.CharField(max_length=50, choices=LABEL_CHOICES, default="personal")
    verified_at = models.DateTimeField(auto_now_add=True)
    is_public = models.BooleanField(default=False)

    class Meta:
        verbose_name = "Linked Email"
        verbose_name_plural = "Linked Emails"

    def __str__(self) -> str:
        return f"{self.email} ({self.label}) -> {self.user}"


class AirlockSettings(models.Model):
    sovereign_gate_enabled = models.BooleanField(
        default=True,
        help_text="Require invite/allowlist for Sovereign (did:key) authentication when SYSTEM_GATE_ENABLED=True.",
    )
    managed_gate_enabled = models.BooleanField(
        default=True,
        help_text="Require invite/allowlist for Managed (did:web) authentication when SYSTEM_GATE_ENABLED=True.",
    )
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
    )

    def save(self, *args: Any, **kwargs: Any) -> None:
        self.pk = 1
        super().save(*args, **kwargs)

    class Meta:
        verbose_name = "Airlock Settings"
        verbose_name_plural = "Airlock Settings"

    def __str__(self) -> str:
        return "Airlock Settings"
