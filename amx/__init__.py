"""AMX: post-quantum key exchange and sealed state for P2P agent networks.

Research prototype. Pure-Python ML-KEM is not constant time; do not use
this code to protect real data.
"""
from .capsule import Capsule, CapsuleError, open_capsule, rewrap, seal, verify_chain
from .handshake import HandshakeError, Initiator, Responder, Session
from .identity import AgentCard, Directory, EphemeralPool, StaticIdentity
from .primitives import Policy

__all__ = [
    "AgentCard", "Capsule", "CapsuleError", "Directory", "EphemeralPool",
    "HandshakeError", "Initiator", "Policy", "Responder", "Session",
    "StaticIdentity", "open_capsule", "rewrap", "seal", "verify_chain",
]
