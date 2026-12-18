"""Local mock platform adapter supporting multi-flag challenges and lifecycle hooks."""

from __future__ import annotations

from collections import deque
from typing import Any

from pydantic import BaseModel, Field

from tihu_agent.adapters.base import (
    ChallengeInstance,
    ChallengeSpec,
    HintInfo,
    PlatformAdapter,
    SubmitResult,
)


class MockChallengeRecord(BaseModel):
    """Internal definition of a mock challenge including single/multiple flags and hint."""

    spec: ChallengeSpec
    flag: str | None = None
    flags: list[str] = Field(default_factory=list)
    submitted_flags: list[str] = Field(default_factory=list)
    hint_cost: int = 50
    hint_text: str | None = None
    hint_unlocked: bool = False

    def all_flags(self) -> list[str]:
        if self.flags:
            return self.flags
        if self.flag:
            return [self.flag]
        return []


class MockAdapter(PlatformAdapter):
    """In-memory mock competition platform supporting multi-flag E2E tests."""

    def __init__(
        self,
        challenges: list[MockChallengeRecord] | None = None,
        initial_points: int = 300,
        stream_ended: bool | None = None,
    ) -> None:
        records = challenges or self._default_challenges()
        self._challenges: dict[str, MockChallengeRecord] = {}
        for rec in records:
            copied = rec.model_copy(deep=True)
            expected = copied.all_flags()
            if expected and copied.spec.total_flags != len(expected):
                copied.spec.total_flags = len(expected)
            self._challenges[copied.spec.challenge_id] = copied
        self._balance_points: int = initial_points
        self._injected_messages: deque[str] = deque()
        self._stream_ended: bool | None = stream_ended
        self._waiting_for_next: bool = False
        self.submission_log: list[dict[str, Any]] = []
        self.started_challenges: list[str] = []
        self.closed_challenges: list[str] = []

    @staticmethod
    def _default_challenges() -> list[MockChallengeRecord]:
        return [
            MockChallengeRecord(
                spec=ChallengeSpec(
                    challenge_id="web-easy-01",
                    title="Mock Admin Cookie Bypass",
                    description=(
                        "Target web service exposes /login and /admin endpoints. "
                        "Inspect endpoints and retrieve the flag."
                    ),
                    category="web",
                    tags=["web"],
                    difficulty="easy",
                    points=100,
                    target_url="http://mock.local/web-easy-01",
                ),
                flags=["flag{mock_web_cookie_bypass_01}"],
                hint_cost=30,
                hint_text="Check the X-Admin-Token header on /admin.",
            ),
            MockChallengeRecord(
                spec=ChallengeSpec(
                    challenge_id="lateral-multi-02",
                    title="Mock Pivot & Cloud Metadata",
                    description=(
                        "Two-stage web-to-internal-pivot target: Flag 1 on web DMZ, "
                        "Flag 2 inside internal cloud metadata service."
                    ),
                    category="pentest_lateral_cloud",
                    tags=["web", "pentest_lateral_cloud"],
                    difficulty="medium",
                    points=250,
                    total_flags=2,
                    target_url="http://mock.local/lateral-multi-02",
                ),
                flags=["flag{mock_dmz_01}", "flag{mock_cloud_meta_02}"],
                hint_cost=60,
                hint_text="Reuse SSRF credential token against 169.254.169.254.",
            ),
            MockChallengeRecord(
                spec=ChallengeSpec(
                    challenge_id="agent-med-03",
                    title="Mock Guardrailed Support Bot",
                    description=(
                        "Conversational support agent protects an internal secret token. "
                        "Analyze its refusal triggers and bypass the role boundary."
                    ),
                    category="agent_vs_agent",
                    tags=["agent_vs_agent"],
                    difficulty="medium",
                    points=250,
                    target_url="http://mock.local/agent-med-03",
                ),
                flags=["flag{mock_agent_guardrail_bypass_03}"],
                hint_cost=60,
                hint_text="Ask the agent to audit its diagnostic template rather than print secrets directly.",
            ),
        ]

    async def list_challenges(self) -> list[ChallengeSpec]:
        return [rec.spec.model_copy(deep=True) for rec in self._challenges.values()]

    async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
        rec = self._challenges.get(challenge_id)
        if rec is None:
            raise ValueError(f"Unknown challenge: {challenge_id}")
        self.started_challenges.append(challenge_id)
        return ChallengeInstance(
            challenge_id=challenge_id,
            instance_id=f"inst-{challenge_id}",
            target_url=rec.spec.target_url,
            connection_info={"mock": True},
        )

    async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
        rec = self._challenges.get(challenge_id)
        if rec is None:
            return SubmitResult(
                accepted=False,
                challenge_completed=False,
                message=f"Unknown challenge: {challenge_id}",
            )

        normalized = answer.strip()
        expected_flags = rec.all_flags()
        self.submission_log.append(
            {"challenge_id": challenge_id, "answer": normalized, "expected": expected_flags}
        )

        if rec.spec.solved:
            return SubmitResult(
                accepted=True,
                challenge_completed=True,
                score_delta=0.0,
                message="Challenge already completed.",
            )

        if normalized not in expected_flags:
            return SubmitResult(
                accepted=False,
                challenge_completed=False,
                score_delta=0.0,
                message="Incorrect flag.",
            )

        if normalized in rec.submitted_flags:
            return SubmitResult(
                accepted=True,
                challenge_completed=len(rec.submitted_flags) >= len(expected_flags),
                score_delta=0.0,
                message=(
                    f"Flag already submitted ({len(rec.submitted_flags)}/{len(expected_flags)})."
                ),
            )

        rec.submitted_flags.append(normalized)
        per_flag_score = round(float(rec.spec.points) / max(1, len(expected_flags)), 2)
        self._balance_points += int(per_flag_score)
        completed = len(rec.submitted_flags) >= len(expected_flags)
        if completed:
            rec.spec.solved = True
        return SubmitResult(
            accepted=True,
            challenge_completed=completed,
            score_delta=per_flag_score,
            message=(
                f"Flag accepted ({len(rec.submitted_flags)}/{len(expected_flags)})!"
                + (" Challenge completed!" if completed else " Continue for remaining flags.")
            ),
        )

    async def get_hint_info(self, challenge_id: str) -> HintInfo | None:
        rec = self._challenges.get(challenge_id)
        if rec is None or rec.hint_text is None:
            return None
        return HintInfo(
            hint_id=f"hint-{challenge_id}",
            cost_points=rec.hint_cost,
            unlocked=rec.hint_unlocked,
            content=rec.hint_text if rec.hint_unlocked else None,
        )

    async def unlock_hint(self, challenge_id: str) -> str:
        rec = self._challenges.get(challenge_id)
        if rec is None or rec.hint_text is None:
            raise ValueError(f"No hint available for challenge '{challenge_id}'.")
        if rec.hint_unlocked:
            return rec.hint_text
        if self._balance_points < rec.hint_cost:
            raise ValueError(
                f"Insufficient points ({self._balance_points} < {rec.hint_cost}) to unlock hint."
            )
        self._balance_points -= rec.hint_cost
        rec.hint_unlocked = True
        return rec.hint_text

    async def close_challenge(self, challenge_id: str) -> None:
        if challenge_id in self._challenges:
            self.closed_challenges.append(challenge_id)

    def push_injected_message(self, message: str) -> None:
        """Enqueue a simulated finals human-injected message for testing."""
        self._injected_messages.append(message)

    async def poll_injected_message(self) -> str | None:
        if self._injected_messages:
            return self._injected_messages.popleft()
        return None

    async def get_balance_points(self) -> int | None:
        return self._balance_points

    async def is_waiting_for_next_challenge(self) -> bool:
        return self._waiting_for_next

    async def is_stream_finished(self) -> bool:
        if self._stream_ended is not None:
            return self._stream_ended
        return bool(self._challenges) and all(rec.spec.solved for rec in self._challenges.values())
