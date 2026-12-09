"""LangChain StructuredTool integration for TraceGuard."""
from __future__ import annotations
from functools import wraps
from typing import Any, Callable, Mapping
from .models import ActionRequest

def guarded_structured_tool(*, guard, actor: str, tool_name: str,
    operation: str, resource_resolver: Callable[[Mapping[str, Any]], str],
    description: str, func: Callable[..., Any] | None = None,
    coroutine: Callable[..., Any] | None = None, args_schema=None):
    """Wrap a LangChain StructuredTool with policy-gated bound execution.

    actor must come from trusted host authentication/session context, never
    from model-supplied tool arguments. Direct calls to the original callable
    remain outside this enforcement boundary.
    """
    if not isinstance(actor, str) or not actor.strip():
        raise ValueError("actor must be a non-empty trusted identity")
    if not isinstance(tool_name, str) or not tool_name.strip():
        raise ValueError("tool_name must be a non-empty string")
    if not isinstance(operation, str) or not operation.strip():
        raise ValueError("operation must be a non-empty string")
    if not callable(resource_resolver):
        raise TypeError("resource_resolver must be callable")
    if func is None and coroutine is None:
        raise ValueError("func or coroutine is required")
    try:
        from langchain_core.tools import StructuredTool
    except ImportError as exc:
        raise ImportError("Install traceguard[langchain] for this integration") from exc

    def make_request(arguments: Mapping[str, Any]) -> ActionRequest:
        if not isinstance(arguments, Mapping):
            raise TypeError("tool arguments must be a mapping")
        resource = resource_resolver(arguments)
        if not isinstance(resource, str) or not resource.strip():
            raise ValueError("resource_resolver must return a non-empty string")
        return ActionRequest(actor=actor, tool=tool_name, operation=operation,
                             resource=resource, arguments=arguments)

    sync_wrapper = None
    if func is not None:
        if not callable(func):
            raise TypeError("func must be callable")
        @wraps(func)
        def sync_wrapper(**kwargs):
            request = make_request(kwargs)
            return guard.execute_bound(
                request, lambda checked: func(**dict(checked.arguments)))

    async_wrapper = None
    if coroutine is not None:
        if not callable(coroutine):
            raise TypeError("coroutine must be callable")
        @wraps(coroutine)
        async def async_wrapper(**kwargs):
            request = make_request(kwargs)
            result = guard.execute_bound(
                request, lambda checked: coroutine(**dict(checked.arguments)))
            return await result

    return StructuredTool.from_function(
        func=sync_wrapper, coroutine=async_wrapper, name=tool_name,
        description=description, args_schema=args_schema)
