"""Verfy in front of a bot: an answer with a wrong price, time or promise does not reach the customer.

One file, nothing to install, Python 3.9 or newer. Copy it next to your bot and set VERFY_BOT_KEY (`verfy truth connect`
gives the key). Then, where the bot sends what the AI wrote:

    from verfy_bot import Guard
    guard = Guard()

    await message.answer(await guard.acheck(message.text, reply))      # aiogram, python-telegram-bot
    bot.send_message(chat_id, guard.check(message.text, reply))        # anything without async

`check` gives back the text to send: the answer itself, or a sentence that a person will answer. Check only what the AI
wrote, not your own menus. The customer's message and the answer go to Verfy to be compared and are kept nowhere.

When Verfy does not answer within two seconds, ``on_error`` decides: "send" (default) sends the bot's answer unchecked,
"stop" sends ``fallback``. A bot never waits longer and never breaks because of this file.

MIT license. https://verfy.dev
"""

from __future__ import annotations

import asyncio
import http.client
import json
import logging
import os
import threading
import time
from urllib.parse import urlsplit

__version__ = "1.0.0"
log = logging.getLogger("verfy_bot")

FALLBACK = "Buni aniq aytish uchun operatorimiz javob beradi."
ANSWER_MAX, MESSAGE_MAX = 20_000, 4_000


class Guard:
    REST_AFTER, REST = 3, 30.0  # this many failures in a row, then no question for this many seconds

    def __init__(self, key: str | None = None, *, on_error: str = "send", fallback: str = FALLBACK, timeout: float = 2.0, url: str = "https://verfy.dev"):
        key = (key or os.environ.get("VERFY_BOT_KEY", "")).strip()
        if not key.startswith("vtk_") or not key.isascii() or not key.isprintable() or " " in key:
            raise ValueError("set VERFY_BOT_KEY to the key `verfy truth connect` gave (it starts with vtk_)")
        if on_error not in ("send", "stop"):
            raise ValueError('on_error is "send" or "stop"')
        at = urlsplit(url)
        if at.scheme != "https" and not (at.scheme == "http" and at.hostname in ("127.0.0.1", "localhost")):
            raise ValueError("url starts with https://")
        self._key, self._at, self.on_error, self.fallback, self.timeout = key, at, on_error, fallback, timeout
        self._failed, self._rest_until, self._lock = 0, 0.0, threading.Lock()

    def check(self, message: str | None, answer: str) -> str:
        """The text to send to the customer."""
        return self.ask(message, answer)["send"]

    async def acheck(self, message: str | None, answer: str) -> str:
        return (await self.aask(message, answer))["send"]

    async def aask(self, message: str | None, answer: str) -> dict:
        return await asyncio.get_running_loop().run_in_executor(None, self.ask, message, answer)

    def ask(self, message: str | None, answer: str) -> dict:
        """``{"decision": "send" | "stop", "send": text, "why": [...], "note": [...], "checked": bool}``. Never raises."""
        if not isinstance(answer, str) or not answer.strip():
            return {"decision": "send", "send": answer, "why": [], "note": [], "checked": False}
        try:
            got = self._get(message if isinstance(message, str) else "", answer)
        except Exception as e:  # noqa: BLE001  the bot goes on whatever happens here
            log.warning("Verfy did not check this answer (%s); on_error=%s", e if isinstance(e, _NotChecked) else type(e).__name__, self.on_error)
            stop = self.on_error == "stop"
            return {"decision": "stop" if stop else "send", "send": self.fallback if stop else answer, "why": [], "note": [], "checked": False}
        if got["decision"] == "stop":
            log.info("Verfy stopped an answer: %s", ", ".join(f"{w.get('fact')} {w.get('verdict')}" for w in got.get("why") or [] if isinstance(w, dict)))
        return got

    def _get(self, message: str, answer: str) -> dict:
        if len(answer) > ANSWER_MAX:
            raise _NotChecked("longer than 20 000 characters")
        with self._lock:
            if time.monotonic() < self._rest_until:
                raise _NotChecked("Verfy did not answer several times; it is asked again in a moment")
        body = json.dumps({"message": message[:MESSAGE_MAX], "answer": answer}).encode()
        done: list = []

        def call() -> None:
            try:
                done.append(self._send(body))
            except Exception as e:  # noqa: BLE001
                done.append(e)
        # a socket's own timeout starts again with every packet; the thread is what keeps the two seconds
        t = threading.Thread(target=call, daemon=True)
        t.start()
        t.join(self.timeout)
        got = done[0] if done else _NotChecked(f"no answer in {self.timeout:g} s")
        with self._lock:
            self._failed = self._failed + 1 if isinstance(got, Exception) else 0
            if self._failed >= self.REST_AFTER:
                self._failed, self._rest_until = 0, time.monotonic() + self.REST
        if isinstance(got, Exception):
            raise got
        return got

    def _send(self, body: bytes) -> dict:
        make = http.client.HTTPSConnection if self._at.scheme == "https" else http.client.HTTPConnection
        c = make(self._at.hostname, self._at.port, timeout=self.timeout)
        try:
            c.request("POST", self._at.path.rstrip("/") + "/api/v1/truth/guard", body, {"Content-Type": "application/json", "Authorization": f"Bearer {self._key}", "User-Agent": f"verfy-bot-py/{__version__}"})
            r = c.getresponse()
            raw = r.read(1_000_000)
        finally:
            c.close()
        if r.status != 200:  # a redirect too: the key goes to one address only
            raise _NotChecked("the key is not valid" if r.status == 401 else f"status {r.status}")
        got = json.loads(raw)
        if not isinstance(got, dict) or got.get("decision") not in ("send", "stop") or not isinstance(got.get("send"), str) or not got["send"].strip():
            raise _NotChecked("an answer that cannot be read")
        return got


class _NotChecked(Exception):
    pass
