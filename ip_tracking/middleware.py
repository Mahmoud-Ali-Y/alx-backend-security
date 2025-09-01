import datetime
from django.http import HttpResponseForbidden
from django.core.cache import cache
from ipgeolocation import IpGeoLocation
from .models import RequestLog, BlockedIP


class RequestLoggingMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        ip = self.get_client_ip(request)

        # Block check
        if BlockedIP.objects.filter(ip_address=ip).exists():
            return HttpResponseForbidden("Your IP has been blocked.")

        # Get cached geolocation
        cache_key = f"geo:{ip}"
        geo_data = cache.get(cache_key)

        if not geo_data:
            try:
                geo = IpGeoLocation(ip)
                geo_data = {
                    "country": geo.country_name or "",
                    "city": geo.city or "",
                }
                cache.set(cache_key, geo_data, 60 * 60 * 24)  # cache 24 hours
            except Exception:
                geo_data = {"country": "", "city": ""}

        # Save log
        RequestLog.objects.create(
            ip_address=ip,
            path=request.path,
            timestamp=datetime.datetime.now(),
            country=geo_data["country"],
            city=geo_data["city"],
        )

        return self.get_response(request)

    def get_client_ip(self, request):
        x_forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR")
        if x_forwarded_for:
            return x_forwarded_for.split(",")[0]
        return request.META.get("REMOTE_ADDR")