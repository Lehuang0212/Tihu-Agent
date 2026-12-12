"""Platform adapters for Tihu-Agent."""

from tihu_agent.adapters.aliyun_adapter import AliyunPlatformAdapter
from tihu_agent.adapters.base import (
    ChallengeCategory,
    ChallengeDifficulty,
    ChallengeInstance,
    ChallengeSpec,
    HintInfo,
    PlatformAdapter,
    SubmitResult,
)
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.adapters.tsecbench_adapter import TSecBenchAdapter

__all__ = [
    "AliyunPlatformAdapter",
    "ChallengeCategory",
    "ChallengeDifficulty",
    "ChallengeInstance",
    "ChallengeSpec",
    "HintInfo",
    "MockAdapter",
    "MockChallengeRecord",
    "PlatformAdapter",
    "SubmitResult",
    "TSecBenchAdapter",
]
