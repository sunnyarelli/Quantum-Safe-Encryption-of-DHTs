"""Agent identities, agent cards and the windowed ephemeral-key pool."""
import os
import time
from dataclasses import dataclass, field

from .primitives import h, kem_keygen


@dataclass(frozen=True)
class AgentCard:
    """Public half of an identity. The 32-byte `id` is a commitment to the
    static encapsulation key, so an agent can be addressed (in a DHT, a
    capability registry, an A2A agent card) by id alone while the 800-1568 B
    key is fetched once and cached."""

    level: int
    ek: bytes

    @property
    def id(self) -> bytes:
        return h(b"amx-id-v1", bytes([self.level]), self.ek)


@dataclass
class StaticIdentity:
    level: int
    ek: bytes
    dk: bytes

    @classmethod
    def generate(cls, level: int = 2) -> "StaticIdentity":
        ek, dk = kem_keygen(level)
        return cls(level, ek, dk)

    @property
    def card(self) -> AgentCard:
        return AgentCard(self.level, self.ek)

    @property
    def id(self) -> bytes:
        return self.card.id


class Directory(dict):
    """id -> AgentCard cache (stand-in for a DHT / registry lookup)."""

    def add(self, card: AgentCard):
        self[card.id] = card


@dataclass
class _Window:
    ek: bytes
    dk: bytes
    created: float
    issued: int = 0
    completed: int = 0


class EphemeralPool:
    """Bounded reuse of one ephemeral ML-KEM key pair across up to
    `max_uses` handshakes or `max_age` seconds, whichever comes first.

    ML-KEM is IND-CCA2, so reusing an encapsulation key across sessions is
    safe for confidentiality; what changes is forward-secrecy granularity,
    which becomes "per window" instead of "per session". The decapsulation
    key is erased as soon as every handshake that used the window finishes,
    or the window expires. max_uses=1 gives classic per-session ephemerals.
    """

    def __init__(self, level: int = 2, max_uses: int = 1, max_age: float = None,
                 clock=time.monotonic):
        self.level = level
        self.max_uses = max_uses
        self.max_age = max_age
        self.clock = clock
        self.windows = {}
        self.current = None
        self.keygens = 0

    def _expired(self, w: _Window) -> bool:
        return self.max_age is not None and self.clock() - w.created > self.max_age

    def acquire(self):
        w = self.windows.get(self.current)
        if w is None or w.issued >= self.max_uses or self._expired(w):
            ek, dk = kem_keygen(self.level)
            self.keygens += 1
            self.current = os.urandom(8)
            w = self.windows[self.current] = _Window(ek, dk, self.clock())
        w.issued += 1
        self._sweep()
        return self.current, w.ek

    def dk_for(self, wid: bytes) -> bytes:
        w = self.windows.get(wid)
        if w is None or self._expired(w):
            raise KeyError("ephemeral window erased")
        return w.dk

    def complete(self, wid: bytes):
        w = self.windows.get(wid)
        if w is None:
            return
        w.completed += 1
        if w.completed >= self.max_uses:
            self._erase(wid)

    def _erase(self, wid: bytes):
        w = self.windows.pop(wid, None)
        if w is not None:
            w.dk = b""  # best effort; Python cannot guarantee zeroization
        if wid == self.current:
            self.current = None

    def _sweep(self):
        for wid in [k for k, w in self.windows.items() if self._expired(w)]:
            self._erase(wid)
