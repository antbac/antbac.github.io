# CWE-384
applicability: native
context: Django view with a hand-written login

## Vulnerable
```python
from django.contrib.auth import authenticate
from django.shortcuts import redirect, render

def login_view(request):
    user = authenticate(request, username=request.POST["username"],
                        password=request.POST["password"])
    if user is None:
        return render(request, "login.html", {"error": "Invalid login"}, status=401)
>>>     request.session["user_id"] = user.pk
    return redirect("/dashboard")
```

## Secure
```python
from django.contrib.auth import authenticate, login
from django.shortcuts import redirect, render

def login_view(request):
    user = authenticate(request, username=request.POST["username"],
                        password=request.POST["password"])
    if user is None:
        return render(request, "login.html", {"error": "Invalid login"}, status=401)
+++     login(request, user)  # new session key (cycle_key), then stores the user
    return redirect("/dashboard")
```

## Why
The password check is correct, but the user ID is written into whatever session the browser arrived with, and that session keeps its key. An attacker who planted their own anonymous `sessionid` cookie in the victim's browser (from a basket session they opened themselves) is logged in as the victim the moment the victim signs in.

## Fix
When nobody is logged in yet, `django.contrib.auth.login()` calls `request.session.cycle_key()`, which moves the data to a brand-new session key and deletes the old one, before it records the user (if a different user was logged in, it flushes the session instead). The pre-login key the attacker knows is now worthless. If you must manage the session yourself, call `request.session.cycle_key()` before storing anything.
