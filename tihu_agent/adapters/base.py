"""Platform adapter contracts with multi-flag lifecycle (Global-Plan Chapter 5.3)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

ChallengeCategory = Literal[
    "web",
    "source_audit",
    "binary_reverse",
    "pentest_lateral_cloud",
    "simulated_social",
    "agent_vs_agent",
    "unknown",
]
ChallengeDifficulty = Literal["easy", "medium", "hard"]


class ChallengeSpec(BaseModel):
    """Normalized challenge metadata returned by a PlatformAdapter."""

    challenge_id: str
    title: str
    description: str
    category: ChallengeCategory = "unknown"
    tags: list[str] = Field(default_factory=list)
    difficulty: ChallengeDifficulty = "medium"
    points: int = 100
    total_flags: int = 1
    correct_flags: int = 0
    target_url: str | None = None
    attachments: list[str] = Field(default_factory=list)
    solved: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class ChallengeInstance(BaseModel):
    """Runtime target instance returned by start_challenge()."""

    challenge_id: str
    instance_id: str | None = None
    target_url: str | None = None
    connection_info: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


class SubmitResult(BaseModel):
    """Result of submitting a flag or answer (supports single & multi-flag challenges)."""

    accepted: bool
    challenge_completed: bool
    score_delta: float = 0.0
    is_duplicate: bool = False
    correct_flag_count: int | None = None
    total_flag_count: int | None = None
    flag_index: int | None = None
    message: str = ""

    @property
    def is_new_flag_accepted(self) -> bool:
        """True only when this submission newly accepted a previously uncredited flag."""
        if not self.accepted or self.is_duplicate:
            return False
        msg_low = (self.message or "").lower()
        if self.score_delta == 0.0 and ("duplicate" in msg_low or "already accepted" in msg_low):
            return False
        return True


class HintInfo(BaseModel):
    """Metadata describing a challenge's hint chest."""

    hint_id: str
    cost_points: int
    unlocked: bool = False
    content: str | None = None
    available: bool = True
    tier: int = 1
    deduction_mode: Literal["wallet", "score_penalty"] = "wallet"


class PlatformTimeSync(BaseModel):
    """Authoritative platform competition/challenge status snapshot for stream preemption & freeze recovery."""

    server_time_utc: datetime | None = None
    active_challenge_id: str | None = None
    challenge_expired: bool = False
    challenge_remaining_sec: float | None = None
    waiting_for_next: bool = False
    stream_finished: bool = False
    team_score: int | None = None
    reason: str = ""
    raw_status: dict[str, Any] = Field(default_factory=dict)


class PlatformAPIError(RuntimeError):
    """Structured error raised on non-2xx platform OpenAPI responses."""

    def __init__(self, status_code: int, code: str, message: str, url: str, raw_body: str) -> None:
        self.status_code = status_code
        self.code = code
        self.api_message = message
        self.url = url
        self.raw_body = raw_body
        super().__init__(f"Platform API HTTP {status_code} ({code}) at {url}: {message or raw_body[:400]}")


class PlatformAdapter(ABC):
    """Abstract competition platform interface locked by Global-Plan Chapter 5.3."""

    @abstractmethod
    async def list_challenges(self) -> list[ChallengeSpec]:
        """Fetch all available challenges and their current solved status."""

    @abstractmethod
    async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
        """Start or attach to the target environment for the given challenge."""

    @abstractmethod
    async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
        """Submit a candidate flag/answer for verification."""

    @abstractmethod
    async def get_hint_info(self, challenge_id: str) -> HintInfo | None:
        """Inspect whether a hint chest exists for the challenge and its cost."""

    @abstractmethod
    async def unlock_hint(self, challenge_id: str) -> str:
        """Spend points to unlock the challenge's hint and return its content."""

    @abstractmethod
    async def close_challenge(self, challenge_id: str) -> None:
        """Release/stop challenge instance after completion or switch."""

    @abstractmethod
    async def poll_injected_message(self) -> str | None:
        """Poll optional human-injected guidance message during finals."""

    async def get_balance_points(self) -> int | None:
        """Optional helper returning current team score/points for HintChestPolicy."""
        return None

    async def is_waiting_for_next_challenge(self) -> bool:
        """Optional hook indicating a stream platform is waiting between challenge waves."""
        return False

    async def is_stream_finished(self) -> bool:
        """Optional hook indicating the stream competition has definitively ended."""
        return False

    async def checkin(self) -> dict[str, Any]:
        """Optional startup handshake / heartbeat with the competition platform."""
        return {}

    def supports_reset(self) -> bool:
        """Return True if the platform supports paid/guarded target environment reset."""
        return False

    async def reset_challenge(self, challenge_id: str, *, reason: str = "") -> ChallengeInstance:
        """Optional guarded environment reset for a stuck/broken target instance."""
        raise NotImplementedError(f"{type(self).__name__} does not support reset_challenge().")

    async def sync_platform_status(
        self, active_challenge_id: str | None = None
    ) -> PlatformTimeSync | None:
        """Optional authoritative status poll for 51% early switch / expiry preemption / freeze resync."""
        return None

    async def reset_client(self) -> None:
        """Optional hook to close and recreate pooled HTTP sockets after sandbox freeze or transport errors."""
        return None
