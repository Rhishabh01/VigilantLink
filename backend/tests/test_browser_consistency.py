import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app.main as main
import app.services.orchestrator as orchestrator
from app.models import AnalyzeRequest
from app.services.orchestrator import compute_final_score, normalize_url
from app.services.redis_cache import RedisCache


ORIGINAL_URL = "https://example.com/path?utm_source=brave"
CANONICAL_URL = normalize_url(ORIGINAL_URL)


def _phase1_result():
    return {
        "final_url": "https://example.com/path",
        "hops": [
            {"url": ORIGINAL_URL, "status_code": 200},
            {"url": "https://example.com/path", "status_code": 200},
        ],
        "metadata": {"title": "Example", "description": "Example page"},
        "heuristics": {
            "typosquatting_detected": False,
            "punycode_detected": False,
            "synergy_detected": False,
            "has_suspicious_keywords": False,
        },
        "dns_resolves": True,
        "has_metadata": True,
        "security": {
            "is_safe": True,
            "verdict": "green",
            "risk_score": 0,
            "threat_type": None,
            "vendor_flags": 0,
            "total_vendors": 0,
            "ssl_cert_age_days": None,
            "suspicious_redirects": False,
            "typosquatting_detected": False,
            "ssl_error": False,
            "reasons": [],
            "gsb_matched": False,
            "gsb_threat_type": None,
            "gsb_threats": [],
            "gsb_timed_out": False,
            "da": 5000,
        },
        "duration_ms": 10,
    }


class FakeCache:
    def __init__(self, partial=None):
        self.partial = partial
        self.full = {}
        self.pending = {}

    async def get_full(self, canonical_url):
        return self.full.get(canonical_url)

    async def set_full(self, canonical_url, report):
        self.full[canonical_url] = report

    async def get_partial(self, canonical_url):
        return self.partial

    async def set_partial(self, canonical_url, report):
        self.partial = report

    async def get_pending(self, request_id):
        return self.pending.get(request_id)

    async def set_pending(self, request_id, report):
        self.pending[request_id] = report


def test_phase2_uses_original_url_and_associates_request_id(monkeypatch):
    phase1 = _phase1_result()
    cache = FakeCache()
    analyzed_urls = []

    async def fake_run_phase2(url, phase1_result):
        analyzed_urls.append(url)
        return {
            "security": {
                "is_safe": True,
                "verdict": "green",
                "risk_score": 3,
                "threat_type": None,
                "vendor_flags": 0,
                "total_vendors": 2,
                "ssl_cert_age_days": 1000,
                "domain_age_days": 5000,
                "suspicious_redirects": False,
                "typosquatting_detected": False,
                "reasons": [],
                "gsb_matched": False,
                "gsb_threat_type": None,
            },
            "duration_ms": 5,
        }

    monkeypatch.setattr(main, "run_phase2", fake_run_phase2)
    monkeypatch.setattr(main, "needs_screenshot", lambda *args, **kwargs: False)
    monkeypatch.setattr(main, "redis_cache", cache)

    asyncio.run(
        main._run_phase2_background("request-1", CANONICAL_URL, phase1, ORIGINAL_URL)
    )

    assert analyzed_urls == [ORIGINAL_URL]
    assert cache.full[CANONICAL_URL]["id"] == "request-1"
    assert cache.full[CANONICAL_URL]["url"] == ORIGINAL_URL
    assert cache.full[CANONICAL_URL]["sec"]["da"] == 5000
    assert cache.pending["request-1"] == cache.full[CANONICAL_URL]


def test_failed_phase2_cannot_finalize_preliminary_safe(monkeypatch):
    phase1 = _phase1_result()
    cache = FakeCache()

    async def failing_run_phase2(url, phase1_result):
        raise RuntimeError("deep scan failed")

    monkeypatch.setattr(main, "run_phase2", failing_run_phase2)
    monkeypatch.setattr(main, "redis_cache", cache)

    asyncio.run(
        main._run_phase2_background("request-2", CANONICAL_URL, phase1, ORIGINAL_URL)
    )

    assert cache.full == {}
    result = cache.pending["request-2"]
    assert result["url"] == ORIGINAL_URL
    assert result["p3"] == "failed"
    assert result["sec"]["safe"] is False
    assert result["sec"]["v"] == "yellow"


def test_partial_cache_hit_keeps_returned_and_phase2_request_ids_in_sync(monkeypatch):
    phase1 = _phase1_result()
    stage1 = main._build_stage1_response("cached-request", ORIGINAL_URL, phase1)
    stage1["_phase1_raw"] = phase1
    cache = FakeCache(partial=stage1)
    scheduled = []

    async def noop_check(request):
        return None

    def fake_background(*args):
        scheduled.append(args)
        return asyncio.sleep(0)

    monkeypatch.setattr(main, "rate_limiter", SimpleNamespace(check=noop_check))
    monkeypatch.setattr(main, "resolve_and_validate", lambda url: (True, None, "ok"))
    monkeypatch.setattr(main, "redis_cache", cache)
    monkeypatch.setattr(main, "_run_phase2_background", fake_background)

    body = AnalyzeRequest(url="https://example.com/path?utm_source=edge")
    result = asyncio.run(main.analyze_link(None, body))

    assert result["id"] == "cached-request"
    assert scheduled
    assert scheduled[0][0] == "cached-request"
    assert scheduled[0][3] == str(body.url)


def test_background_refresh_preserves_original_url(monkeypatch):
    phase1 = _phase1_result()
    analyzed_urls = []

    async def fake_run_phase1(url):
        analyzed_urls.append(url)
        return phase1

    async def fake_run_phase2(url, phase1_result):
        analyzed_urls.append(url)
        return {
            "security": {
                "is_safe": True,
                "verdict": "green",
                "risk_score": 3,
                "threat_type": None,
                "vendor_flags": 0,
                "total_vendors": 2,
                "ssl_cert_age_days": 1000,
                "domain_age_days": 5000,
                "suspicious_redirects": False,
                "typosquatting_detected": False,
                "reasons": [],
                "gsb_matched": False,
                "gsb_threat_type": None,
            },
            "duration_ms": 5,
        }

    monkeypatch.setattr(orchestrator, "run_phase1", fake_run_phase1)
    monkeypatch.setattr(orchestrator, "run_phase2", fake_run_phase2)

    cache = RedisCache()
    asyncio.run(cache._background_refresh(CANONICAL_URL, ORIGINAL_URL))

    assert analyzed_urls == [ORIGINAL_URL, ORIGINAL_URL]
    refreshed = cache._fallback_full[CANONICAL_URL]
    assert refreshed["url"] == ORIGINAL_URL
    assert refreshed["sec"]["da"] == 5000


def test_phase2_reuses_phase1_domain_age_for_scoring():
    heuristics = {
        "typosquatting_detected": False,
        "punycode_detected": False,
        "synergy_detected": False,
        "has_suspicious_keywords": False,
    }
    external = {
        "phishtank_flagged": False,
        "openphish_flagged": False,
        "ssl_cert_age_days": 1000,
        "ssl_timed_out": False,
        "phishtank_timed_out": False,
        "openphish_timed_out": False,
        "rdap_timed_out": False,
    }
    hops = [{"url": "https://example.com", "status_code": 200}]
    common = dict(
        heuristics=heuristics,
        external=external,
        hops=hops,
        final_url="https://example.com",
        dns_resolves=True,
        has_metadata=True,
        ssl_error=False,
    )

    score_without_age, _, _, _ = compute_final_score(**common)
    score_with_age, _, _, _ = compute_final_score(
        **common, domain_age_days=1
    )

    assert score_with_age > score_without_age


def test_browser_url_serialization_variants_share_cache_key():
    assert normalize_url("https://Example.com") == normalize_url("https://example.com/")
