// Cloudflare Pages Function: POST /api/contact
// Verifies Cloudflare Turnstile, validates the form, and emails it via Resend.
// Required environment variables (Pages > Settings > Variables and Secrets):
//   TURNSTILE_SECRET_KEY  (secret)  - from Cloudflare Turnstile
//   RESEND_API_KEY        (secret)  - a Resend key with "Sending access" only
//   CONTACT_TO                      - where enquiries go, e.g. you@yourdomain.com.au
//   CONTACT_FROM                    - verified Resend sender, e.g. website@yourdomain.com.au

const LIMITS = { name: 100, business: 120, email: 200, phone: 40, interest: 80, message: 2000 };
const INTERESTS = [
  "Free 30-minute health check",
  "Essential Eight gap assessment ($612.10)",
  "Protect plan",
  "Something else",
];

function redirect(request, path) {
  return Response.redirect(new URL(path, request.url).toString(), 303);
}

function clean(value, max) {
  // Strip control characters (incl. CR/LF, so nothing can inject email headers) and trim.
  return String(value ?? "").replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "").trim().slice(0, max);
}

function oneLine(value) {
  return value.replace(/[\r\n]+/g, " ");
}

export async function onRequestPost({ request, env }) {
  try {
    const type = request.headers.get("content-type") || "";
    if (!type.includes("application/x-www-form-urlencoded") && !type.includes("multipart/form-data")) {
      return new Response("Unsupported form", { status: 415 });
    }
    const length = Number(request.headers.get("content-length") || 0);
    if (length > 20000) return new Response("Too large", { status: 413 });

    const form = await request.formData();

    // Honeypot: real people never fill this hidden field.
    if (clean(form.get("website"), 200)) return redirect(request, "/thanks.html");

    // Cloudflare Turnstile (spam protection)
    const token = clean(form.get("cf-turnstile-response"), 4096);
    if (!token || !env.TURNSTILE_SECRET_KEY) return redirect(request, "/form-error.html");
    const verify = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      body: new URLSearchParams({
        secret: env.TURNSTILE_SECRET_KEY,
        response: token,
        remoteip: request.headers.get("CF-Connecting-IP") || "",
      }),
    });
    const outcome = await verify.json();
    if (!outcome.success) return redirect(request, "/form-error.html");

    const data = {};
    for (const [key, max] of Object.entries(LIMITS)) data[key] = clean(form.get(key), max);

    const emailOk = /^[^\s@<>()",;:]+@[^\s@<>()",;:]+\.[^\s@<>()",;:]{2,}$/.test(data.email);
    if (!data.name || !data.business || !emailOk) return redirect(request, "/form-error.html");
    if (!INTERESTS.includes(data.interest)) data.interest = "Something else";

    const text = [
      `New enquiry from the SecBox website`,
      ``,
      `Name:      ${oneLine(data.name)}`,
      `Business:  ${oneLine(data.business)}`,
      `Email:     ${data.email}`,
      `Phone:     ${oneLine(data.phone) || "-"}`,
      `Interest:  ${data.interest}`,
      ``,
      `Message:`,
      data.message || "-",
    ].join("\n");

    const send = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.RESEND_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from: env.CONTACT_FROM,
        to: [env.CONTACT_TO],
        reply_to: data.email,
        subject: `Website enquiry: ${oneLine(data.interest)} - ${oneLine(data.business)}`.slice(0, 180),
        text,
      }),
    });
    if (!send.ok) return redirect(request, "/form-error.html");

    return redirect(request, "/thanks.html");
  } catch (err) {
    return redirect(request, "/form-error.html");
  }
}

export async function onRequest({ request }) {
  // Anything other than POST
  return redirect(request, "/#contact");
}
