"""Atomic disk checkpointing (temp file + fsync + replace) for crash/shutdown resilience."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any, TypeVar

from pydantic import BaseModel

TModel = TypeVar("TModel", bound=BaseModel)


def _safe_challenge_filename_id(challenge_id: str) -> str:
    """Sanitize challenge_id without collisions (e.g., 'a/b' vs 'a_b')."""
    if all(ch.isalnum() or ch in ("-", "_") for ch in challenge_id):
        return challenge_id
    sanitized = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in challenge_id)
    digest = hashlib.sha256(challenge_id.encode("utf-8")).hexdigest()[:8]
    return f"{sanitized}__{digest}"


def save_json_atomic(target_path: Path, payload: dict[str, Any] | BaseModel) -> Path:
    """Persist JSON atomically via same-directory temp file + fsync + os.replace."""
    target = Path(target_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    serializable = payload.model_dump(mode="json") if isinstance(payload, BaseModel) else payload
    raw_json = json.dumps(serializable, ensure_ascii=False, indent=2, default=str)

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
    """Load JSON file if it exists; return default if missing."""
    target = Path(target_path)
    if not target.exists():
        return default
    return json.loads(target.read_text(encoding="utf-8"))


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
        if model_cls is not None:
            return model_cls.model_validate(raw)
        return raw

    def list_saved_challenges(self) -> list[str]:
        """Return list of challenge checkpoint filenames without prefix/suffix."""
        ids: list[str] = []
        for path in sorted(self.checkpoints_dir.glob("challenge_*.json")):
            ids.append(path.stem.removeprefix("challenge_"))
        return ids
