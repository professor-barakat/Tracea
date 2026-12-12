"""
Per-tenant model budget (AI-15) and service metrics (AI-20).

The budget counts calls to a model provider per tenant over a sliding hour. When a tenant has used it up, the service
answers with the rules provider and says so in the grounding notes, so one noisy tenant cannot run up the bill or
starve the others. The rules provider itself costs nothing and is never limited.

Metrics are kept in memory and served in the Prometheus text format at GET /metrics. Tokens come from the provider's
own usage report when it sends one, and are estimated at 4 characters a token otherwise; cost is tokens times the
prices set in AI_COST_INPUT_PER_MTOK and AI_COST_OUTPUT_PER_MTOK (USD per million tokens, 0 for a local model).
Both live in one process: with several replicas, each keeps its own budget and its own counters.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

BUCKETS = (0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0)


class TenantBudget:
    def __init__(self, clock=time.monotonic) -> None:
        self._clock = clock
        self._calls: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, tenant: str, per_hour: int) -> bool:
        """Count one model call for the tenant if it is under its hourly limit. per_hour <= 0 means no limit."""
        if per_hour <= 0:
            return True
        now = self._clock()
        with self._lock:
            q = self._calls[tenant]
            while q and now - q[0] >= 3600:
                q.popleft()
            if len(q) >= per_hour:
                return False
            q.append(now)
            return True

    def used(self, tenant: str) -> int:
        now = self._clock()
        with self._lock:
            return sum(1 for t in self._calls.get(tenant, ()) if now - t < 3600)

    def reset(self) -> None:
        with self._lock:
            self._calls.clear()


def _label(v: str) -> str:
    return v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        self.requests: dict[tuple[str, str], int] = defaultdict(int)  # (provider asked, outcome)
        self.errors: dict[tuple[str, str], int] = defaultdict(int)  # (provider, error type)
        self.tokens: dict[tuple[str, str], int] = defaultdict(int)  # (provider, input|output)
        self.cost: dict[str, float] = defaultdict(float)
        self.dropped = 0
        self.ungrounded = 0
        self.hist_counts = [0] * (len(BUCKETS) + 1)
        self.hist_sum = 0.0

    def observe(self, provider: str, outcome: str, seconds: float, dropped: int, grounded: bool) -> None:
        with self._lock:
            self.requests[(provider, outcome)] += 1
            self.dropped += dropped
            self.ungrounded += 0 if grounded else 1
            self.hist_sum += seconds
            for i, b in enumerate(BUCKETS):
                if seconds <= b:
                    self.hist_counts[i] += 1
                    break
            else:
                self.hist_counts[-1] += 1

    def error(self, provider: str, kind: str) -> None:
        with self._lock:
            self.errors[(provider, kind)] += 1

    def usage(self, provider: str, tokens_in: int, tokens_out: int, usd: float) -> None:
        with self._lock:
            self.tokens[(provider, "input")] += tokens_in
            self.tokens[(provider, "output")] += tokens_out
            self.cost[provider] += usd

    def render(self) -> str:
        with self._lock:
            out = [
                "# HELP tracea_ai_requests_total Analyses served, by the provider configured and what answered.",
                "# TYPE tracea_ai_requests_total counter",
            ]
            out += [
                f'tracea_ai_requests_total{{provider="{_label(p)}",outcome="{_label(o)}"}} {n}'
                for (p, o), n in sorted(self.requests.items())
            ]
            out += [
                "# HELP tracea_ai_model_errors_total Model calls that failed and fell back to the rules provider.",
                "# TYPE tracea_ai_model_errors_total counter",
            ]
            out += [
                f'tracea_ai_model_errors_total{{provider="{_label(p)}",error="{_label(k)}"}} {n}'
                for (p, k), n in sorted(self.errors.items())
            ]
            out += [
                "# HELP tracea_ai_tokens_total Tokens sent to and received from model providers.",
                "# TYPE tracea_ai_tokens_total counter",
            ]
            out += [
                f'tracea_ai_tokens_total{{provider="{_label(p)}",direction="{d}"}} {n}'
                for (p, d), n in sorted(self.tokens.items())
            ]
            out += [
                "# HELP tracea_ai_cost_usd_total Estimated model cost in US dollars.",
                "# TYPE tracea_ai_cost_usd_total counter",
            ]
            out += [f'tracea_ai_cost_usd_total{{provider="{_label(p)}"}} {v:.6f}' for p, v in sorted(self.cost.items())]
            out += [
                "# HELP tracea_ai_grounding_dropped_total Sentences and recommendations dropped by the grounding check.",
                "# TYPE tracea_ai_grounding_dropped_total counter",
                f"tracea_ai_grounding_dropped_total {self.dropped}",
                "# HELP tracea_ai_ungrounded_total Answers that were not fully grounded.",
                "# TYPE tracea_ai_ungrounded_total counter",
                f"tracea_ai_ungrounded_total {self.ungrounded}",
                "# HELP tracea_ai_request_seconds Time to answer one analysis.",
                "# TYPE tracea_ai_request_seconds histogram",
            ]
            cum = 0
            for b, n in zip(BUCKETS, self.hist_counts):
                cum += n
                out.append(f'tracea_ai_request_seconds_bucket{{le="{b}"}} {cum}')
            cum += self.hist_counts[-1]
            out += [
                f'tracea_ai_request_seconds_bucket{{le="+Inf"}} {cum}',
                f"tracea_ai_request_seconds_sum {self.hist_sum:.6f}",
                f"tracea_ai_request_seconds_count {cum}",
            ]
            return "\n".join(out) + "\n"


BUDGET = TenantBudget()
METRICS = Metrics()
