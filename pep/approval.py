"""Sessions that wait for a second person.

The PDP answers a write request with a denial that names a session and says how long
someone has to approve it. Until then the PEP holds the session back: nobody can connect
to the PLC with it. Like every decision the denial has a TTL, and each time that runs out
the PEP asks again, until the answer is final or the time is up.
"""

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import Protocol

EXPIRED = "approval_expired"


class Answer(Protocol):
    verdict: str
    reason: str
    ttl_s: int
    # Set as long as an approver can still say yes.
    approval_expires_in_s: int | None


class PendingSession:
    def __init__(self, session_id: str, source_ip: str, deadline: float) -> None:
        self.id = session_id
        self.source_ip = source_ip
        self.deadline = deadline
        # Why the session will not start, once that is certain.
        self.reason: str | None = None
        # Whether the PDP ended the session itself, or has yet to be told.
        self.ended_by_pdp = False
        self.over = asyncio.Event()

    def refuse(self, reason: str, by_pdp: bool = False) -> None:
        """Give up on the session. The first reason counts."""
        if self.reason is None:
            self.reason, self.ended_by_pdp = reason, by_pdp
            self.over.set()

    async def wait[A: Answer](
        self, first: A, ask: Callable[[], Awaitable[A | None]], retry_s: float
    ) -> tuple[A, float] | None:
        """Return the decision that releases the session and when it was asked for, or None
        if it was refused. ask returns None if the PDP cannot be reached: that releases
        nothing, it only takes longer."""
        pause = first.ttl_s
        while True:
            left = self.deadline - time.monotonic()
            if left <= 0:
                self.refuse(EXPIRED)
            else:
                try:
                    async with asyncio.timeout(min(pause, left)):
                        await self.over.wait()
                except TimeoutError:
                    pass
            if self.reason is not None:
                return None
            if time.monotonic() >= self.deadline:
                continue
            asked_at = time.monotonic()
            answer = await ask()
            if self.reason is not None:
                # Killed or withdrawn while the question was open, so a yes is worth nothing.
                return None
            if answer is None:
                pause = retry_s
            elif answer.verdict == "allow":
                return answer, asked_at
            elif answer.approval_expires_in_s is None:
                self.refuse(answer.reason, by_pdp=True)
            else:
                pause = answer.ttl_s
