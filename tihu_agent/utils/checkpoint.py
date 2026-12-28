"""Atomic disk checkpointing (temp file + fsync + replace) for crash/shutdown resilience."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, TypeVar

from pydantic import BaseModel

logger = logging.getLogger(__name__)
TModel = TypeVar("TModel", bound=BaseModel)


def migrate_legacy_checkpoint_dict(raw: dict[str, Any]) -> dict[str, Any]:
    """Migrate legacy checkpoint fields (e.g. active_tier='pro' -> 'fast')."""
    if isinstance(raw, dict) and raw.get("active_tier") == "pro":
        logger.warning(
            "Migrating legacy checkpoint active_tier='pro' to 'fast' (challenge_id=%s)",
            raw.get("challenge_id", "unknown"),
        )
        raw = dict(raw)
        raw["active_tier"] = "fast"
    return raw


def _safe_challenge_filename_id(challenge_id: str) -> str:
    """Sanitize challenge_id without collisions (e.g., 'a/b' vs 'a_b')."""
    if all(ch.isalnum() or ch in ("-", "_") for ch in challenge_id):
        return challenge_id
    sanitized = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in challenge_id)
    digest = hashlib.sha256(challenge_id.encode("utf-8")).hexdigest()[:8]
    return f"{sanitized}__{digest}"


def _backup_path_for(target: Path) -> Path:
    return target.with_suffix(target.suffix + ".bak")


def save_json_atomic(target_path: Path, payload: dict[str, Any] | BaseModel) -> Path:
    """Persist JSON atomically via same-directory temp file + fsync + os.replace with .bak snapshot."""
    target = Path(target_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    serializable = payload.model_dump(mode="json") if isinstance(payload, BaseModel) else payload
    raw_json = json.dumps(serializable, ensure_ascii=False, indent=2, default=str)

    if target.exists():
        bak_path = _backup_path_for(target)
        try:
            shutil.copy2(target, bak_path)
        except OSError:
            pass

    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(raw_json)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise
    return target


def load_json_safe(target_path: Path, default: Any = None) -> Any:
    """Load JSON file if it exists; recover from .bak if primary is corrupt, else return default."""
    target = Path(target_path)
    bak_path = _backup_path_for(target)
    if target.exists():
        try:
            return json.loads(target.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            if bak_path.exists():
                try:
                    return json.loads(bak_path.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, OSError):
                    return default
            return default
    if bak_path.exists():
        try:
            return json.loads(bak_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return default
    return default


def compute_skills_lock_manifest(prompts_dir: Path) -> dict[str, str]:
    """Compute raw-byte SHA-256 manifest for all *.md files under prompts_dir (no text decoding)."""
    root = Path(prompts_dir)
    if not root.exists():
        return {}
    manifest: dict[str, str] = {}
    for p in sorted(root.rglob("*.md"), key=lambda item: item.relative_to(root).as_posix()):
        if not p.is_file():
            continue
        rel_key = p.relative_to(root).as_posix()
        manifest[rel_key] = hashlib.sha256(p.read_bytes()).hexdigest()
    return manifest


def verify_skills_lock(
    prompts_dir: Path,
    expected_manifest: dict[str, str],
) -> tuple[bool, list[str]]:
    """Verify raw-byte SHA-256 digests against expected_manifest without reading or logging file text."""
    actual = compute_skills_lock_manifest(prompts_dir)
    drift_reasons: list[str] = []
    for rel_key in sorted(expected_manifest.keys()):
        if rel_key not in actual:
            drift_reasons.append(f"missing:{rel_key}")
        elif actual[rel_key] != expected_manifest[rel_key]:
            drift_reasons.append(f"hash_mismatch:{rel_key}")
    for rel_key in sorted(actual.keys()):
        if rel_key not in expected_manifest:
            drift_reasons.append(f"unexpected:{rel_key}")
    return (len(drift_reasons) == 0), drift_reasons


class CheckpointManager:
    """Manages global orchestrator checkpoints and per-challenge state snapshots."""

    def __init__(self, checkpoints_dir: Path) -> None:
        self.checkpoints_dir = Path(checkpoints_dir)
        self.checkpoints_dir.mkdir(parents=True, exist_ok=True)

    @property
    def global_state_path(self) -> Path:
        return self.checkpoints_dir / "global_state.json"

    def challenge_path(self, challenge_id: str) -> Path:
        return self.checkpoints_dir / f"challenge_{_safe_challenge_filename_id(challenge_id)}.json"

    def save_global_state(self, state: dict[str, Any] | BaseModel) -> Path:
        return save_json_atomic(self.global_state_path, state)

    def load_global_state(self, model_cls: type[TModel] | None = None) -> Any:
        raw = load_json_safe(self.global_state_path)
        if raw is None:
            return None
        if model_cls is not None:
            return model_cls.model_validate(raw)
        return raw

    def save_challenge_state(self, challenge_id: str, state: dict[str, Any] | BaseModel) -> Path:
        return save_json_atomic(self.challenge_path(challenge_id), state)

    def load_challenge_state(self, challenge_id: str, model_cls: type[TModel] | None = None) -> Any:
        raw = load_json_safe(self.challenge_path(challenge_id))
        if raw is None:
            return None
        if isinstance(raw, dict):
            raw = migrate_legacy_checkpoint_dict(raw)
        if model_cls is not None:
            return model_cls.model_validate(raw)
        return raw

    def list_saved_challenges(self) -> list[str]:
        """Return list of challenge checkpoint filenames without prefix/suffix."""
        ids: list[str] = []
        for path in sorted(self.checkpoints_dir.glob("challenge_*.json")):
            ids.append(path.stem.removeprefix("challenge_"))
        return ids


try:
    from tihu_agent.core.receipts import OutboxEntry, RuntimeOutbox
except Exception:  # pragma: no cover - optional re-export guard
    OutboxEntry = None  # type: ignore[assignment,misc]
    RuntimeOutbox = None  # type: ignore[assignment,misc]
