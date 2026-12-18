"""Immutable policy. An invalid configuration prevents startup."""

import tomllib
from dataclasses import asdict, dataclass, fields
from pathlib import Path

from .schema import TOOLS
from .wire import digest


@dataclass(frozen=True, slots=True)
class Policy:
    deny_tools: tuple[str, ...] = ("file_delete",)
    ask_tools: tuple[str, ...] = ("shell", "code_exec", "file_write", "file_edit",
                                  "database", "package_install", "browser", "other", "delegate")
    # Exact ASCII DNS names. Unlisted structured web destinations are denied.
    web_hosts: tuple[str, ...] = ()
    mcp_servers: tuple[str, ...] = ()
    child_tools: tuple[str, ...] = ("file_read",)
    protected_segments: tuple[str, ...] = (".ssh", ".aws", ".env", ".gnupg", ".kube")
    max_tool_calls: int = 100
    max_llm_requests: int = 50
    max_subagents: int = 8
    max_delegation_depth: int = 8
    max_session_events: int = 2000
    max_sessions: int = 1000
    max_tokens_per_request: int = 128000
    session_seconds: int = 3600
    approval_seconds: int = 120
    audit_rows: int = 10000
    # Log every Nth allow. All ask and deny decisions are logged.
    sample_allow_every: int = 1

    def __post_init__(self):
        for field in fields(self):
            value = getattr(self, field.name)
            if isinstance(field.default, tuple):
                if type(value) is not tuple or any(
                    type(v) is not str or not v.strip() for v in value
                ):
                    raise ValueError(f"Expected a tuple of strings for {field.name}")
            elif type(value) is not int or not 1 <= value <= 1_000_000_000:
                raise ValueError(f"Expected a positive integer for {field.name}")
        if self.max_delegation_depth > 64:
            raise ValueError("A delegation tree can have at most 64 levels")
        if set(self.deny_tools + self.ask_tools + self.child_tools) - set(TOOLS):
            raise ValueError("Use canonical tool names in policy")
        if set(self.deny_tools) & set(self.ask_tools):
            raise ValueError("A tool cannot be both denied and approval-gated")
        for host in self.web_hosts:
            if not host.isascii() or host != host.lower() or any(
                not part or not part.replace("-", "").isalnum() for part in host.split(".")
            ):
                raise ValueError("web_hosts requires lowercase ASCII host names")

    @property
    def fingerprint(self) -> str:
        return digest(asdict(self))

    @classmethod
    def load(cls, path: str | Path):
        with open(path, "rb") as stream:
            config = tomllib.load(stream)
        if config.keys() - {f.name for f in fields(cls)}:
            raise ValueError("Unknown policy setting")
        return cls(**{k: tuple(v) if isinstance(v, list) else v for k, v in config.items()})
