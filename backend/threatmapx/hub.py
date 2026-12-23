"""Sends live updates to every open dashboard."""
from __future__ import annotations

import asyncio
import contextlib
import json

from fastapi import WebSocket


class Hub:
    QUEUE = 500

    def __init__(self) -> None:
        self.loop: asyncio.AbstractEventLoop | None = None
        self.clients: dict[WebSocket, asyncio.Queue[str]] = {}

    def publish(self, message: dict) -> None:
        """Safe to call from any thread."""
        if self.loop and not self.loop.is_closed():
            self.loop.call_soon_threadsafe(self._fan_out, json.dumps(message, ensure_ascii=False))

    def _fan_out(self, text: str) -> None:
        for queue in self.clients.values():
            if queue.full():  # a slow browser: drop its backlog and tell it to reload everything
                while not queue.empty():
                    queue.get_nowait()
                queue.put_nowait('{"type":"refresh"}')
            else:
                queue.put_nowait(text)

    async def serve(self, ws: WebSocket) -> None:
        await ws.accept()
        queue: asyncio.Queue[str] = asyncio.Queue(self.QUEUE)
        self.clients[ws] = queue

        async def sender() -> None:
            while True:
                try:
                    text = await asyncio.wait_for(queue.get(), timeout=20)
                except TimeoutError:
                    text = '{"type":"ping"}'
                await ws.send_text(text)

        async def reader() -> None:  # notices when the browser goes away
            while True:
                await ws.receive_text()

        tasks = [asyncio.create_task(sender()), asyncio.create_task(reader())]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            self.clients.pop(ws, None)
            for task in tasks:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
