
document.addEventListener("DOMContentLoaded", () => {
    const toast = document.getElementById("toast");

    // ----------------------------------------
    // TOAST NOTIFICATIONS
    // ----------------------------------------

    let toastTimer;

    function showToast(message, type = "success") {
        if (!toast) {
            alert(message);
            return;
        }

        clearTimeout(toastTimer);

        toast.textContent = message;
        toast.className = `toast show ${type}`;

        toastTimer = setTimeout(() => {
            toast.classList.remove("show");
        }, 4000);
    }

    // ----------------------------------------
    // SEND DATA TO FLASK
    // ----------------------------------------

    async function sendForm(url, payload) {
        const csrfToken = document.querySelector(
            'meta[name="csrf-token"]'
        )?.content;

        if (!csrfToken) {
            throw new Error(
                "Security token is missing. Please reload the page."
            );
        }

        const response = await fetch(url, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-CSRFToken": csrfToken
            },
            body: JSON.stringify(payload)
        });

        const result = await response.json().catch(() => ({}));

        if (!response.ok) {
            throw new Error(
                result.error || "Something went wrong. Please try again."
            );
        }

        return result;
    }

    // ----------------------------------------
    // SHOW / HIDE PASSWORD
    // ----------------------------------------

    document.querySelectorAll("[data-toggle]").forEach(button => {
        button.addEventListener("click", () => {
            const targetId = button.dataset.toggle;
            const field = document.getElementById(targetId);

            if (!field) return;

            field.type =
                field.type === "password" ? "text" : "password";

            const isHidden = field.type === "password";

            button.setAttribute(
                "aria-label",
                isHidden ? "Show password" : "Hide password"
            );

            button.textContent = isHidden ? "Show" : "Hide";
        });
    });

    // ----------------------------------------
    // REGISTRATION
    // ----------------------------------------

    const registerForm = document.getElementById("registerForm");

    if (registerForm) {
        registerForm.addEventListener("submit", async event => {
            event.preventDefault();

            const fullName =
                document.getElementById("fullname")?.value.trim() || "";

            const email =
                document.getElementById("regEmail")?.value.trim() || "";

            const username =
                document.getElementById("username")?.value.trim() || "";

            const password =
                document.getElementById("regPassword")?.value || "";

            const confirmPassword =
                document.getElementById("confirmPassword")?.value || "";

            const terms =
                document.getElementById("terms")?.checked || false;

            if (password !== confirmPassword) {
                showToast("Passwords do not match.", "error");
                return;
            }

            if (!terms) {
                showToast("Please accept the terms.", "error");
                return;
            }

            const button = registerForm.querySelector(
                'button[type="submit"]'
            );

            if (button?.disabled) return;

            if (button) button.disabled = true;

            try {
                const result = await sendForm("/register", {
                    full_name: fullName,
                    email,
                    username,
                    password,
                    terms
                });

                showToast(
                    result.message || "Registration successful!",
                    "success"
                );

                if (result.redirect) {
                    setTimeout(() => {
                        window.location.href = result.redirect;
                    }, 1000);
                } else {
                    registerForm.reset();
                    updatePasswordStrength();
                }

            } catch (error) {
                showToast(error.message, "error");

            } finally {
                if (button) button.disabled = false;
            }
        });
    }

    // ----------------------------------------
    // LOGIN: USERNAME OR EMAIL
    // ----------------------------------------

    const loginForm = document.getElementById("loginForm");

    if (loginForm) {
        loginForm.addEventListener("submit", async event => {
            event.preventDefault();

            const identifierField =
                document.getElementById("loginIdentifier");

            const passwordField =
                document.getElementById("password");

            if (!identifierField || !passwordField) {
                showToast("Login form fields are missing.", "error");
                return;
            }

            const identifier = identifierField.value.trim();
            const password = passwordField.value;

            if (!identifier || !password) {
                showToast(
                    "Please enter your username/email and password.",
                    "error"
                );
                return;
            }

            const button = loginForm.querySelector(
                'button[type="submit"]'
            );

            if (button?.disabled) return;

            if (button) button.disabled = true;

            try {
                const result = await sendForm("/login", {
                    identifier: identifier,
                    password: password
                });

                showToast(
                    result.message || "Login successful!",
                    "success"
                );

                setTimeout(() => {
                    window.location.href =
                        result.redirect || "/dashboard";
                }, 700);

            } catch (error) {
                showToast(error.message, "error");

            } finally {
                if (button) button.disabled = false;
            }
        });
    }

    // ----------------------------------------
    // FORGOT PASSWORD
    // ----------------------------------------

    const forgotPasswordLink = document.getElementById(
        "forgotPasswordLink"
    );

    if (forgotPasswordLink) {
        forgotPasswordLink.addEventListener("click", async event => {
            event.preventDefault();

            const email = window.prompt(
                "Enter the email address associated with your account:"
            );

            if (email === null) return;

            const cleanEmail = email.trim();

            if (!cleanEmail ||
                !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {

                showToast(
                    "Please enter a valid email address.",
                    "error"
                );
                return;
            }

            try {
                const result = await sendForm("/forgot-password", {
                    email: cleanEmail
                });

                showToast(
                    result.message ||
                    "If an account exists for that email, a password-reset link will be sent.",
                    "success"
                );

            } catch (error) {
                showToast(error.message, "error");
            }
        });
    }

    // ----------------------------------------
    // LOGOUT
    // ----------------------------------------

    const logoutButton = document.getElementById("logoutButton");

    if (logoutButton) {
        logoutButton.addEventListener("click", async () => {
            if (logoutButton.disabled) return;

            logoutButton.disabled = true;

            try {
                const result = await sendForm("/logout", {});

                window.location.href = result.redirect || "/";

            } catch (error) {
                showToast(error.message, "error");
                logoutButton.disabled = false;
            }
        });
    }

    // ----------------------------------------
    // PASSWORD STRENGTH
    // ----------------------------------------

    const passwordField = document.getElementById("regPassword");
    const strengthBar = document.getElementById("strengthBar");
    const strengthText = document.getElementById("strengthText");

    function updatePasswordStrength() {
        if (!passwordField || !strengthBar || !strengthText) return;

        const value = passwordField.value;

        let score = 0;

        if (value.length >= 12) score++;
        if (/[A-Z]/.test(value)) score++;
        if (/[a-z]/.test(value)) score++;
        if (/[0-9]/.test(value)) score++;
        if (/[^A-Za-z0-9]/.test(value)) score++;

        const labels = [
            "Very weak",
            "Weak",
            "Fair",
            "Good",
            "Strong",
            "Very strong"
        ];

        strengthBar.style.width = `${score * 20}%`;
        strengthText.textContent = labels[score];
    }

    if (passwordField && strengthBar && strengthText) {
        passwordField.addEventListener(
            "input",
            updatePasswordStrength
        );

        updatePasswordStrength();
    }
});
