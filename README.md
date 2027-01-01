# SC Intelligence

Site: `index.html` and `fonts/`, served by GitHub Pages.
Backend: `worker.js`, deployed to Cloudflare as `sc-intelligence` whenever it changes.

Secrets (Settings > Secrets and variables > Actions):

- `CLOUDFLARE_API_TOKEN`: a token made from Cloudflare's "Edit Cloudflare Workers" template
- `EXEC_CODE`: the executive access code. Never write it in a file here.
- `EMAILJS_PRIVATE_KEY`: optional, only if the EmailJS account requires a private key

The version number lives in both `index.html` and `worker.js`. Raise both with every change.
