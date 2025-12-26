import random
from django.shortcuts import render, redirect
from django.contrib import messages
from django.contrib.auth import authenticate, get_user_model, login
from django.core.mail import send_mail
from rest_framework_simplejwt.tokens import RefreshToken

User = get_user_model()

# ---------------- REGISTER ----------------
def register_view(request):
    if request.method == "POST":
        username = request.POST.get("username")
        email = request.POST.get("email")
        password = request.POST.get("password")
        confirm_password = request.POST.get("confirm_password")

        if password != confirm_password:
            messages.error(request, "Passwords do not match")
            return redirect('register')

        if User.objects.filter(username=email).exists():
            messages.error(request, "Email already exists")
            return redirect('register')

        User.objects.create_user(
            username=email,
            email=email,
            password=password
        )

        messages.success(request, "Registration successful. Please login.")
        return redirect('login')

    return render(request, 'register.html')



# ---------------- LOGIN (JWT: ACCESS + REFRESH) ----------------
def login_view(request):
    if request.method == "POST":
        email = request.POST.get("username")
        password = request.POST.get("password")

        user = authenticate(username=email, password=password)

        if user:
            login(request, user)

            refresh = RefreshToken.for_user(user)
            response = redirect('home')

            # ✅ ACCESS TOKEN
            response.set_cookie(          
                key='access',
                value=str(refresh.access_token),
                httponly=True,
                secure=False,   # 🔒 True in production (HTTPS)
                samesite='Lax'
            )

            # ✅ REFRESH TOKEN (NEW ADDITION)
            response.set_cookie(
                key='refresh',
                value=str(refresh),
                httponly=True,
                secure=False,   # 🔒 True in production (HTTPS)
                samesite='Lax'
            )

            return response

        else:
            messages.error(request, "Invalid credentials")
            return redirect('login')

    return render(request, 'login.html')


# ---------------- HOME ----------------
def home_view(request):
    if not request.user.is_authenticated:
        return redirect('login')

    return render(request, 'home.html')


# ---------------- LOGOUT -------------------
def logout_view(request):
    refresh_token = request.COOKIES.get('refresh')

    if refresh_token:
        try:
            token = RefreshToken(refresh_token)
            token.blacklist()
        except Exception:
            pass

    response = redirect('login')
    response.delete_cookie('access')
    response.delete_cookie('refresh')
    return response

# ---------------- FORGOT PASSWORD ----------------
def forgot_password_view(request):
    if request.method == "POST":
        email = request.POST.get("email")

        try:
            user = User.objects.get(email=email)
        except User.DoesNotExist:
            messages.error(request, "Email not registered")
            return redirect('forgot_password')

        otp = random.randint(100000, 999999)
        request.session['otp'] = otp
        request.session['reset_email'] = email

        send_mail(
            "Password Reset OTP",
            f"Your OTP is {otp}",
            "noreply@example.com",
            [email],
        )

        messages.success(request, "OTP sent to your email")
        return redirect('verify_otp')

    return render(request, 'forgot_password.html')


# ---------------- VERIFY OTP ----------------
def verify_otp_view(request):
    if request.method == "POST":     
        otp_input = request.POST.get("otp")
        new_password = request.POST.get("new_password")

        if int(otp_input) == request.session.get('otp'):
            email = request.session.get('reset_email')
            user = User.objects.get(email=email)
            user.set_password(new_password)
            user.save()

            messages.success(request, "Password reset successful")
            return redirect('login')

        messages.error(request, "Invalid OTP")
        return redirect('verify_otp')

    return render(request, 'verify_otp.html')
