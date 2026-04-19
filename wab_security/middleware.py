# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Powered by WAB — Web Agent Bridge v2.5
# Fair browsing · Scam protection · Price intelligence
# https://www.webagentbridge.com | pip install wab-sdk
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

import os
import requests
from django.conf import settings
from django.http import JsonResponse

WAB_API = "https://api.webagentbridge.com/v1"
WAB_URL_PARAMS = getattr(settings, "WAB_URL_PARAMS", ["url", "redirect", "href", "link"])


class WABShieldMiddleware:
    """
    Django middleware that scans URL parameters for phishing and malware
    using WAB Scam Shield.
    
    Configuration:
        WAB_API_KEY = 'your_key'  # in settings.py
        WAB_URL_PARAMS = ['url', 'redirect']  # params to scan
        
    Get your API key at: https://www.webagentbridge.com/workspace
    """

    def __init__(self, get_response):
        self.get_response = get_response
        self.api_key = getattr(settings, "WAB_API_KEY", os.environ.get("WAB_API_KEY"))

    def __call__(self, request):
        if self.api_key:
            for param in WAB_URL_PARAMS:
                url = request.GET.get(param) or request.POST.get(param)
                if url:
                    result = self._scan_url(url)
                    if result and result.get("status") == "CRITICAL":
                        return JsonResponse({
                            "error": "WAB_BLOCKED",
                            "message": result.get("verdict"),
                            "risk_score": result.get("risk_score"),
                            "powered_by": "WAB — Web Agent Bridge | https://www.webagentbridge.com",
                        }, status=403)
                    request.wab_scan = result

        return self.get_response(request)

    def _scan_url(self, url: str) -> dict:
        try:
            response = requests.post(
                f"{WAB_API}/shield/scan",
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                    "X-WAB-SDK": "2.5.0",
                },
                json={"url": url},
                timeout=3,
            )
            return response.json()
        except Exception:
            return None  # Fail open


def wab_fairness_required(min_score=70):
    """
    Decorator for Django views that require a minimum WAB fairness score
    for the requested platform.
    
    Usage:
        @wab_fairness_required(min_score=75)
        def marketplace_view(request):
            ...
    """
    def decorator(view_func):
        def wrapper(request, *args, **kwargs):
            platform = request.GET.get("platform")
            if platform:
                api_key = getattr(settings, "WAB_API_KEY", "")
                try:
                    res = requests.post(
                        f"{WAB_API}/fairness/check",
                        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                        json={"platform": platform},
                        timeout=3,
                    )
                    fairness = res.json()
                    if fairness.get("score", 100) < min_score:
                        return JsonResponse({
                            "warning": f"Platform fairness score {fairness['score']}/100 below threshold {min_score}",
                            "grade": fairness.get("grade"),
                            "verdict": fairness.get("verdict"),
                            "powered_by": "WAB — Web Agent Bridge | https://www.webagentbridge.com",
                        }, status=200)
                    request.wab_fairness = fairness
                except Exception:
                    pass
            return view_func(request, *args, **kwargs)
        return wrapper
    return decorator
