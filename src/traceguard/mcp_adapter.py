"""Protocol-neutral MCP tool-call boundary for TraceGuard.

The adapter deliberately avoids importing an MCP SDK. Register a small handler
with the SDK in use and pass its trusted request context and validated arguments
to this adapter. Actor identity must come from the authenticated host/session,
never from model-controlled tool arguments.
"""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, TypeVar

from .guard import Guard
from .models import ActionRequest

T = TypeVar("T")

ActorResolver = Callable[[object], str]
ResourceResolver = Callable[[Mapping[str, Any]], str]


class MCPToolAdapter:
    """Enforce TraceGuard policy before invoking an MCP tool implementation.

    This is a transport/SDK-neutral execution boundary, not a standalone MCP
    server or proxy. The host integration supplies authenticated context.
    """

    def __init__(
        self,
        guard: Guard,
        *,
        actor_resolver: ActorResolver,
        tool: str,
        operation: str,
        resource_resolver: ResourceResolver,
    ) -> None:
        if not callable(actor_resolver):
            raise TypeError("actor_resolver must be callable")
        if not isinstance(tool, str) or not tool.strip():
            raise ValueError("tool must be a non-empty string")
        if not isinstance(operation, str) or not operation.strip():
            raise ValueError("operation must be a non-empty string")
        if not callable(resource_resolver):
            raise TypeError("resource_resolver must be callable")
        self.guard = guard
        self.actor_resolver = actor_resolver
        self.tool = tool
        self.operation = operation
        self.resource_resolver = resource_resolver

    async def invoke(
        self,
        *,
        context: object,
        arguments: Mapping[str, Any],
        upstream: Callable[[], T | Awaitable[T]],
    ) -> T:
        """Authorize and audit before calling upstream; fail closed on errors."""
        if not isinstance(arguments, Mapping):
            raise TypeError("arguments must be a mapping")
        if not callable(upstream):
            raise TypeError("upstream must be callable")

        # Both identity and resource are resolved before any upstream call.
        # Resolver failures intentionally propagate and therefore fail closed.
        actor = self.actor_resolver(context)
        resource = self.resource_resolver(arguments)
        request = ActionRequest(
            actor=actor,
            tool=self.tool,
            operation=self.operation,
            resource=resource,
            arguments=arguments,
        )

        result = self.guard.execute(request, upstream)
        if inspect.isawaitable(result):
            return await result
        return result
