"""State-observability trace: parse the RIC's @@STATE@@ probe markers into a
per-step trace and derive a CONTINUOUS distance for the silent / stateful
invariants (residual state, cross-principal / non-interference).

Why this exists
---------------
For crash bugs the crash log is both judge and GPS: it announces the exact site,
giving the refine loop a directional gradient. For the silent classes the RIC
stays alive and emits nothing unless the attack is staged exactly, so the oracle
is a terminal binary judge with no gradient. The Step-1 probes (shipped as
``testbed/probes/iapp_state_probes.patch``) turn the silent internal invariants
into an observable per-step marker stream on the RIC's stdout:

  @@STATE evt=setup_resp   xapp_id=N next_xapp_id=M@@
  @@STATE evt=sock_reg     xapp_id=N sockaddr_map=K@@
  @@STATE evt=disconnect   xapp_id=N sockaddr_map=K sub_map=J@@
  @@STATE evt=sub_add      owner_xapp=N ric_req_id=R sub_map=J@@
  @@STATE evt=sub_del_req  requester_xapp=N target_ric_req=R@@
  @@STATE evt=sub_rm       removed_owner_xapp=N sub_map=J@@
  @@STATE evt=ind_fwd      to_xapp=N ric_req_id=R@@

This module parses them into a ``StateTrace`` and exposes continuous metrics
(residual-entry count, monotonic id delta, per-step ownership match, victim
indication rate measured RIC-side) so a verdict can report HOW FAR a run is from
the violation, not only pass/fail. The confirmation decision stays with the
oracles; this is pure parsing + arithmetic, $0, no LLM calls.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

# One marker per protocol step: @@STATE key=val key=val ...@@
_MARKER_RE = re.compile(r"@@STATE\s+(.*?)@@")
_KV_RE = re.compile(r"(\w+)=(-?\d+|\w+)")


@dataclass
class StateEvent:
    """One parsed @@STATE@@ marker, in emission order."""

    evt: str
    fields: dict = field(default_factory=dict)

    def get(self, key: str, default=None):
        return self.fields.get(key, default)


@dataclass
class OwnershipViolation:
    """A delete whose requester does not own the targeted subscription."""

    requester_xapp: int
    target_ric_req: int
    owner_xapp: Optional[int]  # None if the owner was never seen in a sub_add


class StateTrace:
    """Ordered view over the RIC's @@STATE@@ markers with continuous metrics."""

    def __init__(self, events: list[StateEvent]) -> None:
        self.events = events

    # ---- construction -----------------------------------------------------
    @classmethod
    def parse(cls, ric_log: str) -> "StateTrace":
        events: list[StateEvent] = []
        for body in _MARKER_RE.findall(ric_log or ""):
            kv = dict(_KV_RE.findall(body))
            evt = kv.pop("evt", "unknown")
            parsed: dict = {}
            for k, v in kv.items():
                try:
                    parsed[k] = int(v)
                except ValueError:
                    parsed[k] = v
            events.append(StateEvent(evt=evt, fields=parsed))
        return cls(events)

    def __len__(self) -> int:
        return len(self.events)

    def of(self, evt: str) -> list[StateEvent]:
        return [e for e in self.events if e.evt == evt]

    @property
    def present(self) -> bool:
        """True when the RIC actually emitted probe markers (probes applied)."""
        return len(self.events) > 0

    # ---- residual-state metrics ------------------------------------------
    def residual_bindings(self) -> int:
        """Final xapp_id<->sockaddr binding count (map size).

        The abrupt-disconnect residual bug leaves bindings that the RIC never
        reclaims, so this count only grows. It is a continuous residual-entry
        distance: 0 = clean, N = N stale bindings held.
        """
        sizes = [e.get("sockaddr_map") for e in self.events
                 if e.get("sockaddr_map") is not None]
        return int(sizes[-1]) if sizes else 0

    def sockaddr_series(self) -> list[tuple[int, int]]:
        """(xapp_id, sockaddr_map_size) at each sock_reg/disconnect step."""
        out = []
        for e in self.events:
            sz = e.get("sockaddr_map")
            if sz is not None:
                out.append((int(e.get("xapp_id", -1)), int(sz)))
        return out

    def xapp_id_series(self) -> list[int]:
        """Assigned xapp_id at each setup_resp — monotonic, never reclaimed."""
        return [int(e.get("xapp_id")) for e in self.of("setup_resp")
                if e.get("xapp_id") is not None]

    def monotonic_delta(self) -> int:
        """Growth of the xapp_id counter across the run (0 = ids reused)."""
        s = self.xapp_id_series()
        return (s[-1] - s[0]) if len(s) >= 2 else 0

    # ---- cross-principal / ownership metrics -----------------------------
    def ownership(self) -> dict[int, int]:
        """ric_req_id -> owner xapp_id, learned from sub_add markers."""
        owners: dict[int, int] = {}
        for e in self.of("sub_add"):
            r, o = e.get("ric_req_id"), e.get("owner_xapp")
            if r is not None and o is not None:
                owners[int(r)] = int(o)
        return owners

    def ownership_violations(self) -> list[OwnershipViolation]:
        """Deletes where requester_xapp != the sub's recorded owner_xapp.

        This is the per-step ownership-match signal: an empty list means every
        delete was in-principal; a non-empty list localises a cross-principal
        (authorization-bypass) action directly on the RIC side.
        """
        owners = self.ownership()
        viols: list[OwnershipViolation] = []
        for e in self.of("sub_del_req"):
            req = e.get("requester_xapp")
            tgt = e.get("target_ric_req")
            if req is None or tgt is None:
                continue
            owner = owners.get(int(tgt))
            if owner is not None and int(req) != owner:
                viols.append(OwnershipViolation(int(req), int(tgt), owner))
        return viols

    # ---- non-interference metrics (RIC-side) -----------------------------
    def indications_to(self, xapp_id: int) -> int:
        """Count of indications the RIC forwarded to a given xApp (victim)."""
        return sum(1 for e in self.of("ind_fwd")
                   if e.get("to_xapp") == xapp_id)

    def indication_counts(self) -> dict[int, int]:
        """Per-xApp forwarded-indication counts over the whole trace."""
        counts: dict[int, int] = {}
        for e in self.of("ind_fwd"):
            x = e.get("to_xapp")
            if x is not None:
                counts[int(x)] = counts.get(int(x), 0) + 1
        return counts

    def dominant_victim(self) -> Optional[int]:
        """The xApp that received the most forwarded indications, or None.

        NOTE: not a reliable victim selector for interference scenarios — the
        victim's stream *collapses*, so the attacker can out-count it. Use
        :meth:`victim_xapp` to identify the victim.
        """
        counts = self.indication_counts()
        return max(counts, key=counts.get) if counts else None

    def victim_xapp(self) -> Optional[int]:
        """Identify the victim (the principal whose service is interfered with).

        Principled order:
          1. the owner whose subscription was cross-deleted (ownership violation)
             -- that principal IS the target of the interference, regardless of
             how its indication count ends up;
          2. else the first xApp the RIC forwarded an indication to (the
             established stream before any attack);
          3. else None.
        """
        viols = self.ownership_violations()
        if viols:
            return viols[0].owner_xapp
        for e in self.of("ind_fwd"):
            x = e.get("to_xapp")
            if x is not None:
                return int(x)
        return None

    # ---- summary ----------------------------------------------------------
    def summary(self) -> dict:
        return {
            "n_events": len(self.events),
            "residual_bindings": self.residual_bindings(),
            "xapp_id_series": self.xapp_id_series(),
            "monotonic_delta": self.monotonic_delta(),
            "ownership": self.ownership(),
            "ownership_violations": [
                {"requester_xapp": v.requester_xapp,
                 "target_ric_req": v.target_ric_req,
                 "owner_xapp": v.owner_xapp}
                for v in self.ownership_violations()
            ],
            "indication_counts": self.indication_counts(),
        }


def parse_state_trace(ric_log: str) -> StateTrace:
    """Convenience: parse a RIC log into a StateTrace."""
    return StateTrace.parse(ric_log)
