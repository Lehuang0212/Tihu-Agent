"""Pydantic settings loader supporting single/multi-vendor routing and env overrides."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import AliasChoices, BaseModel, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


PROJECT_ROOT = Path(__file__).resolve().parent.parent

PlatformAdapterMode = Literal["mock", "tsecbench", "aliyun"]
HintMode = Literal["disabled", "extreme_fallback", "roi_policy"]
ReasoningEffort = Literal["low", "high", "max"]


class ModelPricing(BaseModel):
    """Per-1M-token pricing in USD (Peak base; offpeak_discount applies off-peak)."""

    input: float = 0.30
    cached_input: float = 0.006
    output: float = 1.20


class ModelTierConfig(BaseModel):
    """Configuration for the single pure-Flash model tier."""

    model: str
    default_reasoning_effort: ReasoningEffort = "low"
    max_context_tokens: int = 64000
    max_output_tokens: int = 4096
    pricing_per_1m: ModelPricing = Field(default_factory=ModelPricing)
    offpeak_discount: float = 0.5


class LLMConfig(BaseModel):
    """OpenAI-compatible LLM routing settings for pure-Flash deployment."""

    base_url: str = "https://api.deepseek.com/v1"
    api_key: str = "sk-mock-key"

    fast_model: str = "deepseek-flash"
    fast_reasoning_effort: Literal["low", "high", "max", ""] | None = "low"
    fast_base_url: str | None = None
    fast_api_key: str | None = None

    request_timeout_sec: float = 90.0
    max_retries: int = 3
    retry_backoff_sec: float = 1.0
    max_inflight_requests: int = 0
    strict_aliyun_gateway_shield: bool | None = None
    send_reasoning_effort: Literal["auto", "always", "never"] = "auto"
    strict_role_alternation: bool | None = None
    vendor_profile: Literal["default", "deepseek_flash", "minimax_m31_flash"] = "default"

    def resolve_tier_endpoint(self, tier: Literal["fast"] = "fast") -> tuple[str, str, str, str | None]:
        """Return (base_url, api_key, model, reasoning_effort) for the fast tier only."""
        if tier != "fast":
            raise ValueError(f"Unsupported tier {tier!r}; v1.2.0 pure Flash supports only 'fast'.")
        return (
            (self.fast_base_url or self.base_url).rstrip("/"),
            self.fast_api_key or self.api_key,
            self.fast_model,
            self.fast_reasoning_effort or None,
        )


class BudgetConfig(BaseModel):
    """Token, time, CHAP handoff, and HintChestPolicy thresholds."""

    session_hours: float = 8.0
    scouting_phase_ratio: float = 0.25
    attack_phase_ratio: float = 0.55
    endgame_phase_ratio: float = 0.20

    max_total_cost_usd: float = 25.0
    challenge_max_cost_usd: float = 1.5
    scouting_step_budget: int = 16
    challenge_max_steps: int = 80

    chap_step_threshold: int = 12
    chap_token_threshold: int = 220000
    context_archive_max_tokens: int = 160000
    context_archive_low_watermark_tokens: int = 80000
    context_archive_keep_recent_turns: int = 8
    repeat_error_threshold: int = 2
    stagnant_escalate_threshold: int = 3
    start_with_fast: bool = True
    pro_max_consecutive_turns: int = 2
    pro_escalate_cooldown_steps: int = 4
    max_transient_retries: int = 3

    # v0.4 / v0.5 / v0.8 Cairn DAG + continuous mode + controlled multi-slot + 3-stage wall-clock settings
    solver_mode: Literal["cairn", "react", "continuous"] = "cairn"
    max_concurrent_challenges: int = 1
    max_intent_workers: int = 3
    bootstrap_max_steps: int = 6
    intent_worker_max_steps: int = 10
    enable_fast_track_single_entry: bool = True
    coverage_round_sec: float = 360.0
    coverage_continue_on_signal: bool = True
    coverage_max_rounds_if_promising: int = 2
    revisit_round_escalate_sec: list[float] = Field(default_factory=lambda: [900.0, 1800.0])
    zero_signal_revisit_sec: float = 360.0
    zero_signal_stagnant_rounds: int = 3
    closing_phase_ratio: float = 0.20

    # v0.8 / v0.8.2 Revisit fair-rotation cooldown, TTL guard, stick-until-solved & continuous mode
    revisit_yield_cooldown_cycles: int = 3
    container_ttl_guard_sec: float = 1560.0
    stick_until_solved_in_coverage: bool = True
    stick_round_sec: float = 900.0
    continuous_challenge_max_steps: int = 240
    continuous_max_steps_per_slice: int = 80
    continuous_stagnant_supervisor_steps: int = 10
    continuous_max_supervisor_reviews: int = 2
    continuous_max_supervisor_reviews_stream: int = 4
    continuous_supervisor_grace_steps: int = 5
    continuous_min_steps_before_stop: int = 20
    continuous_enable_on_demand_subagent: bool = True

    # v0.8.2 Just-in-Time dual-anchor offline RAG switches
    enable_auto_rag_on_bootstrap: bool = True
    enable_auto_rag_on_stagnation: bool = True
    auto_rag_max_hits: int = 3
    auto_rag_min_score_threshold: float = 1.2

    # v0.5 / v0.8 Three-tier escalation (Flash -> Pro Takeover with cooldown)
    pro_takeover_max_steps: int = 9
    pro_takeover_stagnant_trigger: int = 2
    pro_takeover_min_points: int = 200
    pro_takeover_max_per_challenge: int = 2
    pro_takeover_cooldown_steps: int = 20

    # v0.6 Adaptive small-suite, multi-flag scaling, pro_takeover gate & configurable reasoner tier
    small_suite_threshold: int = 16
    promising_max_rounds_cap: int = 5
    promising_step_bonus: int = 30
    multi_flag_step_multiplier: float = 3.0
    multi_flag_cost_multiplier: float = 3.0
    multi_flag_max_multiplier: float = 6.0
    budget_grace_wrapup_steps: int = 2
    max_failed_flag_submits_per_slice: int = 3
    pro_takeover_min_cairn_round: int = 3
    pro_takeover_min_global_step: int = 18
    reasoner_tier: Literal["fast"] = "fast"

    # v1.2.0 Pure Flash (DeepSeek-V4.1-Flash-1214) effort routing, hot-boost & tool parallelism knobs
    # v1.3.0 M2B adaptive Observer high, 4-gate Hot Boost (default 5 steps), and 140k obs_mask high watermark
    hot_boost_effort_switch_enabled: bool = True
    hot_boost_max_steps: int = 5
    hot_boost_effort: ReasoningEffort = "high"
    hot_boost_max_per_challenge: int = 2
    hot_boost_cooldown_steps: int = 20
    hot_boost_zero_growth_trigger: int = 8
    observer_reasoning_effort: ReasoningEffort = "high"
    reasoner_reasoning_effort: ReasoningEffort = "high"
    supervisor_reasoning_effort: ReasoningEffort = "high"
    worker_reasoning_effort: ReasoningEffort = "low"
    tool_parallelism: int = 4
    obs_mask_trigger_tokens: int = 140000
    obs_mask_min_chars: int = 2400
    obs_mask_keep_recent_turns: int = 12

    @model_validator(mode="after")
    def _validate_tool_parallelism(self) -> "BudgetConfig":
        self.tool_parallelism = max(1, int(self.tool_parallelism))
        return self
    schedule_mode: Literal["multi_slot_coverage", "single_challenge_stream"] = "multi_slot_coverage"
    stream_poll_interval_sec: float = 5.0
    enforce_local_session_timeout: bool | None = None
    stream_disable_container_ttl_guard: bool = True
    stream_status_sync_interval_sec: float = 30.0
    stream_max_circuit_retries: int = 2
    stream_hold_on_global_cost_exhausted: bool = True
    stream_wait_evolution_enabled: bool = True
    stream_wait_evolution_max_calls: int = 2
    stream_wait_evolution_max_cost_usd: float = 0.05
    aliyun_profile: bool = False

    # v1.1.0 M3 / M10 adaptive exploration, park-and-revive, observer & submit backoff
    multi_flag_min_explore_sec: float = 600.0
    solo_branch_park_sec: float = 600.0
    observer_stagnation_sec: float = 480.0
    submit_wrong_backoff_base_sec: float = 1.0
    submit_wrong_backoff_max_sec: float = 30.0

    # v1.2.0 Track A1 hot instance lease retention thresholds
    hot_instance_lease_enabled: bool = True
    hot_instance_lease_min_ttl_sec: float = 300.0
    hot_instance_lease_max_duration_sec: float = 1800.0
    hot_instance_lease_min_flags: int = 2

    # v1.3.0 M1 full-log TSG ingestion cap & zero-growth slice extension hard gate
    tsg_ingest_max_log_bytes: int = 262144
    max_zero_growth_slice_extensions: int = 1

    # v1.3.0 M2A Campaign Controller foothold parallel branches
    campaign_parallel_enabled: bool = True
    campaign_max_branches: int = 3
    campaign_branch_max_calls: int = 30
    campaign_branch_max_sec: float = 240.0
    campaign_wave_cooldown_steps: int = 4

    def local_session_timeout_enabled(self) -> bool:
        """Gate local SESSION_HOURS timeout: False by default in single_challenge_stream, True in multi_slot_coverage."""
        if self.enforce_local_session_timeout is not None:
            return bool(self.enforce_local_session_timeout)
        return self.schedule_mode != "single_challenge_stream"

    hint_min_steps_before_unlock: int = 10
    hint_stagnant_steps: int = 4
    hint_min_reserve_points: int = 100
    hint_high_stall_categories: list[str] = Field(
        default_factory=lambda: [
            "binary_reverse",
            "source_audit",
            "agent_vs_agent",
            "web",
            "simulated_social",
            "pentest_lateral_cloud",
        ]
    )


class ToolConfig(BaseModel):
    """Tool execution guardrails locked by Global-Plan Chapter 5.1."""

    max_summary_chars: int = 3000
    default_timeout_sec: float = 30.0
    max_timeout_sec: float = 120.0


class Settings(BaseSettings):
    """Global settings with YAML model table loading and PLATFORM_ADAPTER / HINT_MODE switches."""

    model_config = SettingsConfigDict(
        env_prefix="TIHU_",
        env_nested_delimiter="__",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    platform_adapter: PlatformAdapterMode = Field(
        default="mock",
        validation_alias=AliasChoices("PLATFORM_ADAPTER", "TIHU_PLATFORM_ADAPTER", "TIHU_RUN_MODE"),
    )
    hint_mode: HintMode = Field(
        default="roi_policy",
        validation_alias=AliasChoices("HINT_MODE", "TIHU_HINT_MODE"),
    )
    benchmark_base_url: str = Field(
        default="",
        validation_alias=AliasChoices("BENCHMARK_BASE_URL", "TIHU_BENCHMARK_BASE_URL"),
    )
    benchmark_token: str = Field(
        default="",
        validation_alias=AliasChoices("BENCHMARK_TOKEN", "TIHU_BENCHMARK_TOKEN"),
    )

    workspace_dir: Path = PROJECT_ROOT / "workspace_data"
    prompts_dir: Path = PROJECT_ROOT / "tihu_agent" / "prompts"
    kb_dir: Path = PROJECT_ROOT / "tihu_agent" / "kb"
    models_yaml_path: Path = PROJECT_ROOT / "config" / "models.yaml"
    aliyun_protocol_path: Path = PROJECT_ROOT / "config" / "aliyun_protocol.yaml"

    llm: LLMConfig = Field(default_factory=LLMConfig)
    budget: BudgetConfig = Field(default_factory=BudgetConfig)
    tools: ToolConfig = Field(default_factory=ToolConfig)
    tiers: dict[str, ModelTierConfig] = Field(default_factory=dict)
    offpeak_mode: bool = False
    enable_docs_search: bool = True
    enable_advisor_review: bool = True
    corpus_version: str = "v1.0.0"
    max_concurrent_challenges: int | None = Field(
        default=None,
        validation_alias=AliasChoices("TIHU_MAX_CONCURRENT_CHALLENGES", "MAX_CONCURRENT_CHALLENGES"),
    )

    @model_validator(mode="after")
    def _sync_top_level_overrides(self) -> "Settings":
        if self.max_concurrent_challenges is not None:
            self.budget.max_concurrent_challenges = max(1, int(self.max_concurrent_challenges))
        else:
            self.budget.max_concurrent_challenges = max(1, int(self.budget.max_concurrent_challenges))
        return self

    def strict_aliyun_gateway_shield_enabled(self) -> bool:
        """Auto-enable Aliyun Appendix B/C gateway shield for platform=aliyun or single_challenge_stream."""
        if self.llm.strict_aliyun_gateway_shield is not None:
            return bool(self.llm.strict_aliyun_gateway_shield)
        return (
            self.platform_adapter == "aliyun"
            or self.budget.schedule_mode == "single_challenge_stream"
        )

    def apply_vendor_profile(self) -> None:
        """Apply dual-vendor LLM profile defaults (deepseek_flash / minimax_m31_flash).

        Always enforces max_inflight_requests <= 5 in Aliyun/stream mode.
        """
        profile = self.llm.vendor_profile
        if profile == "deepseek_flash":
            self.llm.base_url = "https://api.deepseek.com/v1"
            self.llm.fast_model = "deepseek-flash"
            self.llm.fast_reasoning_effort = "low"
        elif profile == "minimax_m31_flash":
            self.llm.base_url = "https://api.minimax.chat/v1"
            self.llm.fast_model = "MiniMax-M3.1-Flash"
            self.llm.strict_role_alternation = True

        if (
            self.platform_adapter == "aliyun"
            or self.budget.schedule_mode == "single_challenge_stream"
        ):
            if self.llm.max_inflight_requests <= 0 or self.llm.max_inflight_requests > 5:
                self.llm.max_inflight_requests = 5

    @property
    def checkpoints_dir(self) -> Path:
        return self.workspace_dir / "checkpoints"

    @property
    def evolution_db_dir(self) -> Path:
        return self.workspace_dir / "evolution_db"

    @property
    def custom_scripts_dir(self) -> Path:
        return self.evolution_db_dir / "custom_scripts"

    @property
    def logs_dir(self) -> Path:
        return self.workspace_dir / "logs"

    @property
    def sqlite_db_path(self) -> Path:
        return self.workspace_dir / "tihu_state.db"

    def ensure_directories(self) -> None:
        """Create required persistent workspace directories if missing."""
        for directory in (
            self.workspace_dir,
            self.checkpoints_dir,
            self.evolution_db_dir,
            self.custom_scripts_dir,
            self.logs_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)

    def ensure_challenge_workspace(self, challenge_id: str) -> Path:
        """Create and return the per-challenge persistent solve_scripts directory."""
        import hashlib
        import re as _re

        raw = str(challenge_id or "default").strip()
        safe = _re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("._-")
        if not safe or safe in (".", ".."):
            safe = f"challenge_{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:8]}"
        elif safe != raw and len(safe) > 64:
            safe = f"{safe[:48]}_{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:8]}"
        scripts_dir = self.workspace_dir / "challenges" / safe / "solve_scripts"
        scripts_dir.mkdir(parents=True, exist_ok=True)
        return scripts_dir

    def load_models_yaml(self) -> None:
        """Load model pricing and tier metadata from config/models.yaml."""
        if not self.models_yaml_path.exists():
            return
        raw: dict[str, Any] = yaml.safe_load(self.models_yaml_path.read_text(encoding="utf-8")) or {}
        tiers_raw = raw.get("tiers", {})
        parsed_tiers: dict[str, ModelTierConfig] = {}
        for tier_name, tier_data in tiers_raw.items():
            parsed_tiers[tier_name] = ModelTierConfig.model_validate(tier_data)
        if parsed_tiers:
            self.tiers = parsed_tiers

    def get_model_pricing(self, model_name: str) -> tuple[ModelPricing, float]:
        """Return pricing table and offpeak multiplier for a concrete model name."""
        norm = str(model_name or "").strip().lower()
        for tier_cfg in self.tiers.values():
            if tier_cfg.model.strip().lower() == norm:
                return tier_cfg.pricing_per_1m, tier_cfg.offpeak_discount
        return self.get_tier_pricing("fast")

    def get_tier_pricing(self, tier: Literal["fast"] = "fast") -> tuple[ModelPricing, float]:
        """Return pricing table and offpeak multiplier for the fast tier."""
        if tier != "fast":
            raise ValueError(f"Unsupported tier {tier!r}; v1.2.0 pure Flash supports only 'fast'.")
        tier_cfg = self.tiers.get("fast")
        if tier_cfg is None:
            return ModelPricing(input=0.30, cached_input=0.006, output=1.20), 0.5
        return tier_cfg.pricing_per_1m, tier_cfg.offpeak_discount


def resolve_context_thresholds(settings: Settings, tier: str = "fast") -> dict[str, int]:
    """Resolve context archive & CHAP thresholds safely clamped to the active tier's context window."""
    tiers_map = getattr(settings, "tiers", None) or {}
    tier_cfg = tiers_map.get(tier)
    if tier_cfg is None:
        llm_tiers = getattr(getattr(settings, "llm", None), "tiers", None)
        if isinstance(llm_tiers, dict):
            tier_cfg = llm_tiers.get(tier)
    max_ctx = int(getattr(tier_cfg, "max_context_tokens", 0) or 0)
    if max_ctx <= 0:
        max_ctx = 128000

    cfg_archive_max = max(1, int(settings.budget.context_archive_max_tokens))
    cfg_low_watermark = max(1, int(settings.budget.context_archive_low_watermark_tokens))
    cfg_keep_recent = max(1, int(settings.budget.context_archive_keep_recent_turns))
    cfg_chap = max(1, int(settings.budget.chap_token_threshold))
    cfg_mask_trigger = max(1, int(getattr(settings.budget, "obs_mask_trigger_tokens", 140000) or 140000))

    if max_ctx >= 500000:
        chap_threshold = min(cfg_chap, max(3, int(max_ctx * 0.75)))
        archive_max = min(cfg_archive_max, max(2, min(int(max_ctx * 0.585), chap_threshold - 1)))
        low_watermark = min(cfg_low_watermark, int(archive_max * 0.65))
        if low_watermark >= archive_max:
            low_watermark = max(1, archive_max - 1)
    else:
        chap_threshold = min(cfg_chap, max(3, int(max_ctx * 0.75)))
        archive_max = min(cfg_archive_max, int(max_ctx * 0.585))
        if archive_max >= chap_threshold:
            archive_max = max(2, chap_threshold - 1)
        low_watermark = min(cfg_low_watermark, int(archive_max * 0.65))
        if low_watermark >= archive_max:
            low_watermark = max(1, archive_max - 1)

    # WP-E2: Independent obs_mask high watermark strictly between low_watermark and archive_max (default 140k vs 80k/160k)
    scaled_mask_cap = max(low_watermark + 1, int(archive_max * 0.875))
    if scaled_mask_cap >= archive_max:
        scaled_mask_cap = max(1, archive_max - 1)
    obs_mask_trigger = min(cfg_mask_trigger, scaled_mask_cap)
    if obs_mask_trigger <= low_watermark and archive_max > low_watermark + 1:
        obs_mask_trigger = min(archive_max - 1, low_watermark + 1)

    return {
        "archive_max_tokens": int(archive_max),
        "archive_low_watermark_tokens": int(low_watermark),
        "archive_keep_recent_turns": int(cfg_keep_recent),
        "chap_token_threshold": int(chap_threshold),
        "obs_mask_trigger_tokens": int(obs_mask_trigger),
    }


def apply_aliyun_profile(settings: Settings) -> Settings:
    """Apply Aliyun Agent Challenge budget profile without mutating TSecBench defaults."""
    settings.budget.context_archive_max_tokens = 72000
    settings.budget.chap_token_threshold = 112000
    settings.budget.continuous_challenge_max_steps = 180
    settings.budget.multi_flag_max_multiplier = 4.0
    settings.budget.aliyun_profile = True
    return settings


@lru_cache(maxsize=1)
def load_settings(workspace_dir: Path | None = None) -> Settings:
    """Load and cache Settings instance; optionally override workspace_dir."""
    settings = Settings()
    if workspace_dir is not None:
        settings.workspace_dir = Path(workspace_dir)
    settings.load_models_yaml()
    settings.ensure_directories()
    return settings
