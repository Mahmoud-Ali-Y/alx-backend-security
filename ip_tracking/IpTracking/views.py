from django.shortcuts import render

# Create your views here.
from django.http import HttpResponse
from ratelimit.decorators import ratelimit

def user_or_ip(request):
    if request.user.is_authenticated:
        return str(request.user.pk)
    return request.META.get("REMOTE_ADDR")

# Anonymous users → 5 requests per minute (keyed by IP)
@ratelimit(key="ip", rate="5/m", block=True)
# Authenticated users → 10 requests per minute (keyed by user ID)
@ratelimit(key="user_or_ip", rate="10/m", block=True)
def login_view(request):
    return HttpResponse("This is a protected login view.")