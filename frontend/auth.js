/* SentinelAI Public Auth & Demo Launcher */

async function launchInteractiveDemo(btn) {
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Launching Demo...";
  }
  try {
    const res = await fetch("/api/demo/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
    });
    if (!res.ok) throw new Error("Failed to start demo workspace");
    window.location.href = "/app/dashboard";
  } catch (err) {
    alert(err.message);
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Launch Interactive Demo";
    }
  }
}

document.addEventListener("DOMContentLoaded", () => {
  if (window.lucide && typeof window.lucide.createIcons === "function") {
    window.lucide.createIcons();
  }
  // Mobile nav toggle
  const mobileBtn = document.getElementById("pub-mobile-toggle");
  const navLinks = document.getElementById("pub-nav-links");
  if (mobileBtn && navLinks) {
    mobileBtn.addEventListener("click", () => navLinks.classList.toggle("open"));
  }

  // Copy demo password button
  const copyBtn = document.getElementById("btn-copy-demo-pw");
  if (copyBtn) {
    copyBtn.addEventListener("click", async () => {
      const pwText = document.getElementById("demo-pw-text")?.textContent || "NexoraDemo#2026";
      try {
        await navigator.clipboard.writeText(pwText);
        copyBtn.textContent = "Copied!";
        setTimeout(() => { copyBtn.textContent = "Copy"; }, 1800);
      } catch {
        copyBtn.textContent = "NexoraDemo#2026";
      }
    });
  }

  // Demo login buttons (authenticate via /api/auth/login with synthetic demo credentials)
  document.querySelectorAll("[data-demo-login]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const email = btn.dataset.demoLogin;
      const emailInput = document.getElementById("login-email");
      const pwInput = document.getElementById("login-password");
      if (emailInput && pwInput) {
        emailInput.value = email;
        pwInput.value = "NexoraDemo#2026";
        document.getElementById("login-form")?.dispatchEvent(new Event("submit", { cancelable: true }));
      }
    });
  });

  // Demo launch buttons
  document.querySelectorAll("[data-launch-demo]").forEach((btn) => {
    btn.addEventListener("click", () => launchInteractiveDemo(btn));
  });

  // Show/hide password toggles
  document.querySelectorAll("[data-toggle-pw]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const input = document.getElementById(btn.dataset.togglePw);
      if (!input) return;
      const isPw = input.type === "password";
      input.type = isPw ? "text" : "password";
      btn.textContent = isPw ? "Hide" : "Show";
    });
  });

  // Login form
  const loginForm = document.getElementById("login-form");
  if (loginForm) {
    loginForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const errBox = document.getElementById("auth-error");
      const btn = document.getElementById("btn-signin");
      errBox.style.display = "none";
      btn.disabled = true;
      btn.textContent = "Signing In...";

      try {
        const res = await fetch("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            email: document.getElementById("login-email").value.trim(),
            password: document.getElementById("login-password").value,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || "Sign in failed.");
        window.location.href = "/app/dashboard";
      } catch (err) {
        errBox.textContent = err.message;
        errBox.style.display = "block";
        btn.disabled = false;
        btn.textContent = "Sign In";
      }
    });
  }

  // Registration form & password strength
  const regPw = document.getElementById("reg-password");
  const strengthFill = document.getElementById("pw-strength-fill");
  const strengthLabel = document.getElementById("pw-strength-label");
  if (regPw && strengthFill) {
    regPw.addEventListener("input", () => {
      const val = regPw.value;
      let score = 0;
      if (val.length >= 8) score++;
      if (/[A-Z]/.test(val) && /[a-z]/.test(val)) score++;
      if (/\d/.test(val)) score++;
      if (/[^A-Za-z0-9]/.test(val)) score++;

      const widths = ["0%", "25%", "50%", "75%", "100%"];
      const colors = ["#E2E8F0", "#EF4444", "#F59E0B", "#3B82F6", "#22C55E"];
      const labels = ["Enter at least 8 characters", "Weak", "Fair", "Good", "Strong"];
      strengthFill.style.width = widths[score];
      strengthFill.style.background = colors[score];
      strengthLabel.textContent = labels[score];
    });
  }

  const regForm = document.getElementById("register-form");
  if (regForm) {
    regForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const errBox = document.getElementById("auth-error");
      const btn = document.getElementById("btn-register");
      errBox.style.display = "none";

      const pw = document.getElementById("reg-password").value;
      const confirm = document.getElementById("reg-confirm").value;
      if (pw !== confirm) {
        errBox.textContent = "Passwords do not match.";
        errBox.style.display = "block";
        return;
      }

      btn.disabled = true;
      btn.textContent = "Creating Workspace...";

      try {
        const res = await fetch("/api/auth/register", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            full_name: document.getElementById("reg-name").value.trim(),
            email: document.getElementById("reg-email").value.trim(),
            organization_name: document.getElementById("reg-org").value.trim(),
            password: pw,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || "Registration failed.");
        window.location.href = "/app/dashboard";
      } catch (err) {
        errBox.textContent = err.message;
        errBox.style.display = "block";
        btn.disabled = false;
        btn.textContent = "Create Workspace";
      }
    });
  }
});
