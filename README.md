# keyleak

Did a secret key end up in your app's JavaScript, or in your Git history? This checks both. One file, no dependencies.

I wrote it for apps built with AI tools (Lovable, Bolt, Cursor, v0, Replit), where a key in the wrong place is one of the first things to rule out before real users arrive.

```bash
npx github:norskydev/keyleak site https://your-app.com
npx github:norskydev/keyleak repo ./your-repo
```

Only scan apps you own or have permission to test. It reads files and nothing else: it never calls an API with a key it finds, and it prints keys shortened.

## Example

```
Read 14 files from https://your-app.com

SECRET  supabase-service-role  eyJhbGciOiJIUz...(219 chars)
  Supabase service_role key. Skips Row Level Security. Move to the new keys, then deactivate the legacy pair.
  - https://your-app.com/assets/admin-B7x2.js

ok, public  supabase-anon  eyJhbGciOiJIUz...(208 chars)
  Supabase anon key. Meant to be public. Your RLS policies are what protect the data.
  - https://your-app.com/assets/index-D4k1.js

1 secret key found. Deleting the line is not enough: rotate each one.
```

The two old Supabase keys look the same from the outside. keyleak decodes the token and tells you which one you have.

## What it looks for

Supabase (`sb_secret_`, legacy `service_role`), Stripe live keys and webhook secrets, OpenAI, AWS access key ids, GitHub tokens, Resend, and private key blocks. It also lists the Supabase keys that are fine to be public, so you don't rotate the wrong one.

`site` reads the page, then every script on the same domain, including lazy-loaded chunks. `repo` reads every line ever added on any branch, so it finds keys that were deleted later.

Exit code is 1 when a secret is found, so it works in CI. Add `--json` for machine-readable output.

## What it doesn't do

- It can't find a key with no recognisable shape, like a random password.
- It doesn't check whether your database rules are right. A public key plus a missing policy is still a leak.
- A clean result isn't a security review.

For the parts a scanner can't see, here's [what a code audit of an AI-built app covers](https://norsky.dev/blog/code-audit), and I do [fixed-price audits and fixes](https://norsky.dev/services/fix-ai-built-app).

## License

MIT
