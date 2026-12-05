"""Request budgets per client address (core limiter: shared between workers)."""

from app.core.rate_limit import InMemoryRateLimiter

# Each login round trip makes the server call Facebook: a person needs only a few per minute.
flow_limiter = InMemoryRateLimiter(requests_limit=20, window_seconds=60, name="meta_login_flow")
# Meta's servers call these from few addresses: a generous budget that still stops floods.
callback_limiter = InMemoryRateLimiter(requests_limit=120, window_seconds=60, name="meta_login_callbacks")
