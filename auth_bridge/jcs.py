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

import math
from typing import Any


def _escape_string(value: str) -> str:
    parts: list[str] = ['"']
    for ch in value:
        if ch == '"':
            parts.append('\\"')
        elif ch == "\\":
            parts.append("\\\\")
        elif ch == "\x08":
            parts.append("\\b")
        elif ch == "\t":
            parts.append("\\t")
        elif ch == "\n":
            parts.append("\\n")
        elif ch == "\x0c":
            parts.append("\\f")
        elif ch == "\r":
            parts.append("\\r")
        elif ord(ch) < 0x20:
            parts.append(f"\\u{ord(ch):04x}")
        else:
            parts.append(ch)
    parts.append('"')
    return "".join(parts)


def _format_float(value: float) -> str:
    if math.isnan(value) or math.isinf(value):
        raise ValueError("RFC 8785 forbids NaN and Infinity in JSON")
    if value == 0.0:
        return "0"

    sign = "-" if value < 0 else ""
    raw = repr(abs(value))
    if "e" in raw or "E" in raw:
        mantissa, exp_str = raw.lower().split("e", 1)
        exp = int(exp_str)
    else:
        mantissa = raw
        exp = 0

    if "." in mantissa:
        int_part, frac_part = mantissa.split(".", 1)
        digits = int_part + frac_part
        decimal_pos = len(int_part) + exp
    else:
        digits = mantissa
        decimal_pos = len(mantissa) + exp

    stripped_leading = digits.lstrip("0")
    leading_zeros = len(digits) - len(stripped_leading)
    n = decimal_pos - leading_zeros
    d = stripped_leading.rstrip("0")
    k = len(d)

    if k <= n <= 21:
        formatted = d + ("0" * (n - k))
    elif 0 < n <= 21:
        formatted = f"{d[:n]}.{d[n:]}"
    elif -6 < n <= 0:
        formatted = f"0.{'0' * (-n)}{d}"
    else:
        e = n - 1
        exp_sign = "+" if e >= 0 else "-"
        if k == 1:
            formatted = f"{d}e{exp_sign}{abs(e)}"
        else:
            formatted = f"{d[0]}.{d[1:]}e{exp_sign}{abs(e)}"

    return f"{sign}{formatted}"


def _serialize_value(value: Any, parts: list[str]) -> None:
    if value is None:
        parts.append("null")
    elif isinstance(value, bool):
        parts.append("true" if value else "false")
    elif isinstance(value, int):
        parts.append(str(value))
    elif isinstance(value, float):
        parts.append(_format_float(value))
    elif isinstance(value, str):
        parts.append(_escape_string(value))
    elif isinstance(value, (list, tuple)):
        parts.append("[")
        for idx, item in enumerate(value):
            if idx > 0:
                parts.append(",")
            _serialize_value(item, parts)
        parts.append("]")
    elif isinstance(value, dict):
        parts.append("{")
        entries = sorted(
            value.items(),
            key=lambda item: _validate_key(item[0]).encode("utf-16-be"),
        )
        for idx, (key, item_val) in enumerate(entries):
            if idx > 0:
                parts.append(",")
            parts.append(_escape_string(key))
            parts.append(":")
            _serialize_value(item_val, parts)
        parts.append("}")
    else:
        raise TypeError(f"Unsupported type for RFC 8785 JCS serialization: {type(value).__name__}")


def _validate_key(key: Any) -> str:
    if not isinstance(key, str):
        raise TypeError(f"JSON object keys must be strings, got {type(key).__name__}")
    return key


def canonicalize_jcs(value: Any) -> str:
    parts: list[str] = []
    _serialize_value(value, parts)
    return "".join(parts)


def canonicalize_jcs_bytes(value: Any) -> bytes:
    return canonicalize_jcs(value).encode("utf-8")


def canonicalize_signed_document(doc: dict[str, Any]) -> str:
    if "proof" not in doc:
        return canonicalize_jcs(doc)
    body = {k: v for k, v in doc.items() if k != "proof"}
    body_jcs = canonicalize_jcs(body)
    proof_jcs = canonicalize_jcs(doc["proof"])
    if body_jcs == "{}":
        return f'{{"proof":{proof_jcs}}}'
    return f'{body_jcs[:-1]},"proof":{proof_jcs}}}'
