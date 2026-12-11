# Deploying the SecBox website to Cloudflare Pages

```
site/
├── public/              <- the website (HTML, CSS, logo, security headers)
└── functions/api/contact.js   <- the contact form handler (runs on Cloudflare)
```

## 1. Fill in the placeholders
Search every file for `[` and replace the bracketed placeholders:
your business name, ABN, suburb, email, phone, domain, your name and
qualifications, the report turnaround ([X] business days), the Turnstile
site key, and the GST note on the monthly prices. Have a lawyer review
`privacy.html`.

## 2. Put it on GitHub (recommended)
Create a new **private** repository (e.g. `secbox-website`) and upload the
whole `site` folder's contents (both `public/` and `functions/`).

## 3. Create the Pages project
Cloudflare dashboard -> Workers & Pages -> Create -> Pages -> Connect to Git.
Pick the repository, then:
- Framework preset: **None**
- Build command: *(leave empty)*
- Build output directory: **public**

Note: the drag-and-drop upload in the dashboard does not deploy the
`functions/` folder, so the contact form would not work that way. Use
Git (above) or the command line from the `site` folder:
`npx wrangler pages deploy public`

## 4. Turnstile (spam protection for the form)
Cloudflare dashboard -> Turnstile -> Add widget -> add your domain ->
Managed mode. Copy:
- the **site key** into `public/index.html` (`data-sitekey="..."`)
- the **secret key** into the Pages project as an encrypted variable
  `TURNSTILE_SECRET_KEY` (Settings -> Variables and Secrets)

## 5. Resend (delivers form messages to you)
- In Resend, verify your domain (add the DNS records it shows in Cloudflare DNS).
- Create a **new** API key with *Sending access* only, separate from the
  one your SecBox server uses.
- Add Pages variables: `RESEND_API_KEY` (encrypted), `CONTACT_TO` (your
  inbox), `CONTACT_FROM` (e.g. `website@yourdomain.com.au`).
- Redeploy so the function picks them up.

## 6. Your domain
Pages project -> Custom domains -> add `yourdomain.com.au` and
`www.yourdomain.com.au`. Turn on "Always Use HTTPS" in SSL/TLS settings.

## 7. Publish your report-signing key
On your SecBox server run `sudo secbox gap pubkey`, save the public key as
`public/secbox-report-signing.pub.pem`, and paste its fingerprint into
`public/verify.html`. Redeploy.

## 8. Check it
- Send yourself a test enquiry from the live form.
- Test the security headers at securityheaders.com (expect an A or A+).
- Open the site on your phone.

## Optional privacy upgrade
The fonts load from Google Fonts. To avoid that, download Space Grotesk and
Inter, put the `.woff2` files in `public/fonts/`, replace the Google Fonts
`<link>` with `@font-face` rules in `styles.css`, and remove the two Google
domains from the Content-Security-Policy in `public/_headers`.
