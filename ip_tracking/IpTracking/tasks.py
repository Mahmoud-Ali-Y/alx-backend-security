from datetime import timedelta
from django.utils import timezone
from celery import shared_task
from django.db.models import Count
from .models import RequestLog, SuspiciousIP


SENSITIVE_PATHS = ["/admin", "/login"]


@shared_task
def analyze_requests():
    one_hour_ago = timezone.now() - timedelta(hours=1)

    # Find IPs with more than 100 requests in the last hour
    heavy_users = (
        RequestLog.objects.filter(timestamp__gte=one_hour_ago)
        .values("ip_address")
        .annotate(request_count=Count("id"))
        .filter(request_count__gt=100)
    )

    for entry in heavy_users:
        SuspiciousIP.objects.get_or_create(
            ip_address=entry["ip_address"],
            reason="Exceeding 100 requests per hour",
        )

    # Find IPs accessing sensitive paths
    sensitive_access = (
        RequestLog.objects.filter(timestamp__gte=one_hour_ago, path__in=SENSITIVE_PATHS)
        .values_list("ip_address", flat=True)
        .distinct()
    )

    for ip in sensitive_access:
        SuspiciousIP.objects.get_or_create(
            ip_address=ip,
            reason="Accessed sensitive path (/admin or /login)",
        )