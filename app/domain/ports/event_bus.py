from typing import Any, Callable


class DomainEvent:
    def __init__(self, name: str, data: dict[str, Any]):
        self.name = name
        self.data = data


class EventBus:
    def __init__(self):
        self._handlers: dict[str, list[Callable]] = {}

    async def publish(self, event: DomainEvent) -> None:
        for handler in self._handlers.get(event.name, []):
            await handler(event)

    async def subscribe(self, event_name: str, handler: Callable) -> None:
        if event_name not in self._handlers:
            self._handlers[event_name] = []
        self._handlers[event_name].append(handler)
