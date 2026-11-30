"""Local resource limits (PROTOCOL_V1.md section 10). Defaults are local policy."""
from __future__ import annotations

import dataclasses

from .errors import Category, E2EEError

MAX_ARTIFACT_BYTES = 4096
MAX_ARTIFACT_TEXT = 5468  # 6 prefix + 5462 Base64URL characters
MAX_ARTIFACT_RAW_INPUT = 5724  # text + at most 256 bytes of exterior whitespace
MAX_EXTERIOR_WHITESPACE = 256
FRAMING_OVERHEAD = 1024
U64_MAX = 2**64 - 1
I63_MAX = 2**63 - 1


@dataclasses.dataclass(frozen=True)
class Limits:
    max_payload: int = 1_048_576
    max_pending_invitations: int = 16
    max_relationships: int = 4096
    invitation_lifetime_ms: int = 24 * 3600 * 1000
    # Deferral (section 8.2 suggested defaults per local identity)
    deferral_max_entries: int = 32
    deferral_max_bytes: int = 8 * 1024 * 1024
    deferral_residence_ms: int = 24 * 3600 * 1000

    def __post_init__(self) -> None:
        for f in dataclasses.fields(self):
            v = getattr(self, f.name)
            if not isinstance(v, int) or isinstance(v, bool) or v <= 0:
                raise E2EEError(Category.INVALID_ARGUMENT, f"limit {f.name} must be a positive int")
        if self.max_payload + FRAMING_OVERHEAD > U64_MAX:
            raise E2EEError(Category.INVALID_ARGUMENT, "max_payload overflow")
        if self.invitation_lifetime_ms > I63_MAX or self.deferral_residence_ms > I63_MAX:
            raise E2EEError(Category.INVALID_ARGUMENT, "duration overflow")

    @property
    def max_envelope(self) -> int:
        return self.max_payload + FRAMING_OVERHEAD

    @property
    def max_signed_message(self) -> int:
        return self.max_payload + FRAMING_OVERHEAD
