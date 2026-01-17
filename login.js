// login.js

const googleBtn = document.getElementById("google-login");
const emailBtn = document.getElementById("email-login");
const forgotBtn = document.getElementById("forgot-password");
const resetBtn = document.getElementById("reset-password");
const signupBtn = document.getElementById("email-signup");
const tabSignin = document.getElementById("tab-signin");
const tabRegister = document.getElementById("tab-register");
const signinForm = document.getElementById("signin-form");
const registerForm = document.getElementById("register-form");
const formTitle = document.getElementById("form-title");
const formSubtitle = document.getElementById("form-subtitle");


// Password visibility toggle function
function setupPasswordToggle(inputId, toggleId) {
  const input = document.getElementById(inputId);
  const toggle = document.getElementById(toggleId);
  if (!input || !toggle) return;

  toggle.addEventListener('click', () => {
    const type = input.getAttribute('type') === 'password' ? 'text' : 'password';
    input.setAttribute('type', type);
    toggle.textContent = type === 'password' ? '👁️' : '🙈';
  });
}

// Password visibility toggle for all .pw-toggle buttons
document.querySelectorAll('.pw-toggle').forEach(btn => {
  btn.addEventListener('click', () => {
    const wrapper = btn.closest('.login-password-wrapper');
    const input = wrapper.querySelector('input');
    if (input.type === 'password') {
      input.type = 'text';
      btn.textContent = 'Hide';
    } else {
      input.type = 'password';
      btn.textContent = 'Show';
    }
  });
});

// Setup password toggles
setupPasswordToggle('login-password', 'toggle-login-password');
setupPasswordToggle('signup-password', 'toggle-signup-password');
setupPasswordToggle('signup-password-confirm', 'toggle-signup-confirm');
setupPasswordToggle('new-password', 'toggle-new-password');


// ---------- Tabs: Sign in / Register ----------

tabSignin.addEventListener("click", () => {
  tabSignin.classList.add("login-tab-active");
  tabRegister.classList.remove("login-tab-active");
  signinForm.classList.remove("hidden");
  registerForm.classList.add("hidden");
  formTitle.textContent = "Sign in to continue";
  formSubtitle.textContent = "Use your account to track scans, enforce limits and access reports.";
});

tabRegister.addEventListener("click", () => {
  tabRegister.classList.add("login-tab-active");
  tabSignin.classList.remove("login-tab-active");
  registerForm.classList.remove("hidden");
  signinForm.classList.add("hidden");
  formTitle.textContent = "Create your ThreatLens account";
  formSubtitle.textContent = "Register once to manage your scans, history and premium access.";
});

// ---------- Google (stub) ----------
googleBtn.addEventListener("click", () => {
  window.location.href = "/api/auth/google/start";
});

// ---------- Sign in existing user ----------
emailBtn.addEventListener("click", async () => {
  const email = document.getElementById("login-email").value.trim();
  const password = document.getElementById("login-password").value.trim();
  if (!email || !password) {
    alert("Enter email and password");
    return;
  }

  try {
    const res = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    const data = await res.json();
    if (!res.ok) {
      // Expected backend errors: "User not found", "Invalid credentials", etc.
      throw new Error(data.error || "Login failed");
    }

    localStorage.setItem("authToken", data.token);
    localStorage.setItem("userInfo", JSON.stringify(data.user));
    
    // NEW: Extract first letter of name for avatar
    if (data.user && data.user.name) {
      const firstWord = data.user.name.trim().split(' ')[0];
      const initial = firstWord.charAt(0).toUpperCase();
      console.log('Avatar initial:', initial); // Shows in index.html header
    }

    if (data.user && data.user.is_admin) {
      window.location.href = "/admin";
    } else {
      window.location.href = "/";
    }
  } catch (e) {
    alert(e.message);
  }
});

// ---------- Register new user ----------
signupBtn.addEventListener("click", async () => {
  const name = document.getElementById("signup-name").value.trim();
  const email = document.getElementById("signup-email").value.trim();
  const password = document.getElementById("signup-password").value.trim();
  const passwordConfirm = document
    .getElementById("signup-password-confirm")
    .value.trim();

  if (!name || !email || !password || !passwordConfirm) {
    alert("Enter name, email and both password fields");
    return;
  }

  if (password.length < 8) {
    alert("Password should be at least 8 characters long");
    return;
  }

  if (password !== passwordConfirm) {
    alert("Passwords do not match");
    return;
  }

  try {
    const res = await fetch("/api/auth/signup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, email, password }),
    });
    const data = await res.json();
    if (!res.ok) {
      // Expected backend errors: "User already exists", etc.
      throw new Error(data.error || "Registration failed");
    }

    localStorage.setItem("authToken", data.token);
    localStorage.setItem("userInfo", JSON.stringify(data.user));
    
    // NEW: Extract first letter of name for avatar
    if (data.user && data.user.name) {
      const firstWord = data.user.name.trim().split(' ')[0];
      const initial = firstWord.charAt(0).toUpperCase();
      console.log('Avatar initial:', initial); // Shows in index.html header
    }

    if (data.user && data.user.is_admin) {
      window.location.href = "/admin";
    } else {
      window.location.href = "/";
    }
  } catch (e) {
    alert(e.message);
  }
});

// ---------- Forgot password / OTP reset ----------
forgotBtn.addEventListener("click", async () => {
  const email = document.getElementById("login-email").value.trim();
  if (!email) {
    alert("Enter email first");
    return;
  }

  try {
    const res = await fetch("/api/auth/forgot-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Failed to send OTP");
    document.getElementById("otp-section").classList.remove("hidden");
    alert("OTP sent to your email");
  } catch (e) {
    alert(e.message);
  }
});

resetBtn.addEventListener("click", async () => {
  const email = document.getElementById("login-email").value.trim();
  const otp = document.getElementById("otp-code").value.trim();
  const newPassword = document.getElementById("new-password").value.trim();

  if (!email || !otp || !newPassword) {
    alert("Fill all fields");
    return;
  }

  if (newPassword.length < 8) {
    alert("New password should be at least 8 characters long");
    return;
  }

  try {
    const res = await fetch("/api/auth/reset-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, otp, new_password: newPassword }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Reset failed");
    alert("Password reset. Please login.");
  } catch (e) {
    alert(e.message);
  }
});
