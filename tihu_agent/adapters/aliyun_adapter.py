"""Placeholder adapter for Aliyun Agent Challenge platform (Milestone 4, post 01-11)."""

from __future__ import annotations

from tihu_agent.adapters.base import (
    ChallengeInstance,
    ChallengeSpec,
    HintInfo,
    PlatformAdapter,
    SubmitResult,
)


class AliyunPlatformAdapter(PlatformAdapter):
    """Stub adapter to be implemented once the official 01-11 integration manual is released."""

    def __init__(self, base_url: str = "", token: str = "") -> None:
        self.base_url = base_url
        self.token = token

    async def list_challenges(self) -> list[ChallengeSpec]:
        raise NotImplementedError("AliyunPlatformAdapter awaits 01-11 official integration spec.")

    async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
        raise NotImplementedError("AliyunPlatformAdapter awaits 01-11 official integration spec.")

    async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
        raise NotImplementedError("AliyunPlatformAdapter awaits 01-11 official integration spec.")

    async def get_hint_info(self, challenge_id: str) -> HintInfo | None:
        raise NotImplementedError("AliyunPlatformAdapter awaits 01-11 official integration spec.")

    async def unlock_hint(self, challenge_id: str) -> str:
        raise NotImplementedError("AliyunPlatformAdapter awaits 01-11 official integration spec.")

    async def close_challenge(self, challenge_id: str) -> None:
        raise NotImplementedError("AliyunPlatformAdapter awaits 01-11 official integration spec.")

    async def poll_injected_message(self) -> str | None:
        raise NotImplementedError("AliyunPlatformAdapter awaits 01-11 official integration spec.")
