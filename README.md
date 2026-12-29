# tacitus-plugin-outlook-web-auth

Graph tokens from Outlook on the web, for a Microsoft 365 tenant that
gives the EA no app registration. An owner-zone plugin for
[Tacitus](https://github.com/arpg/tacitus) (`docs/plugins.md` there): its
code runs as the owner, with the owner's tokens, from the owner-private
plugins directory.

Use it only where your organization's rules allow it. The harvest reads
the token Outlook on the web already holds for your own signed-in
session; it does not get around sign-in or multi-factor authentication,
but it does give the EA mail and calendar access that your IT department
did not register an app for.

It declares two owner hooks:

| Hook | What it does |
|---|---|
| auth source `manual-token` (`auth_sources.py:manual_token`, kind `graph`) | Returns the token in `~/.ea/auth/manual_token.txt` when it is for Microsoft Graph or the Outlook REST API and has more than a minute left. `graph_client.authenticate` asks it after the MSAL cache and before any interactive sign-in. |
| cron `harvest` (`*/30 * * * *`) | A headless browser harvest that rewrites that file with a fresh token (`outlook_web.py refresh`), through `ea-plugin.py run-owner outlook-web-auth harvest`. Add it only on an install that uses the harvest. |

Tacitus keeps MSAL silent refresh, the confidential client and the
public-client device-code and interactive flows. With an app
registration, use those (SETUP.md Step 5); this plugin is the path when IT
will not grant one, and a bootstrap for a short outage.

## Two ways to fill the token file

### A pasted token (bootstrap or a short outage only)

You copy a token from the browser's developer tools and paste it into the
file. Both forms work:

*Browser localStorage:*
1. Open outlook.office.com
2. DevTools (F12) > Application > Local Storage > outlook.office.com
3. Find an `msal.*` key whose `target` contains
   `https://graph.microsoft.com`
4. Copy its `secret` value

*Network tab:*
1. DevTools (F12) > Network > filter `graph.microsoft.com`
2. Click any request > Headers > copy the value after
   `Authorization: Bearer `

Then save it:

```bash
echo "YOUR_TOKEN_HERE" > ~/.ea/auth/manual_token.txt
chmod 600 ~/.ea/auth/manual_token.txt
```

**Validation done for you.** `manual_token()` decodes the JWT and refuses
a token whose `aud` is not one of Microsoft Graph
(`00000003-0000-0000-c000-000000000000` or `https://graph.microsoft.com`)
or the Outlook REST API (`https://outlook.office.com`), and refuses one
with under 60 seconds left, printing the expiry and the account it
belonged to. A token it cannot decode at all is used anyway, with a
warning.

A browser-issued Graph token lasts from about an hour to about a day, and
nothing rewrites the file for you unless the harvest runs, so this is a
bootstrap step, not a daily workflow.

### The browser harvest (no app registration)

The path when the tenant blocks app registrations entirely. A Playwright
script opens Outlook in a headless browser, reads the access token that
Outlook keeps in localStorage, and saves it. The browser reuses the SSO
cookies, so no sign-in is needed after the first time. It piggybacks on
Outlook on the web's own MSAL.js token cache, which Microsoft's code
maintains; the token carries Mail and Calendar scopes because it is the
same token Outlook uses itself.

Requires Playwright and its Chromium in the owner's Python (the
interpreter `ea-plugin.py` runs under):
`pip install playwright && playwright install chromium`.

```bash
# First time: a visible browser; sign in to your SSO
EA_CORE_DIR=/opt/ea-system python3 ~/.ea-private/plugins/outlook-web-auth/outlook_web.py login

# Verify it worked
EA_CORE_DIR=/opt/ea-system python3 ~/.ea-private/plugins/outlook-web-auth/outlook_web.py check
```

Then add the cron line `ea-plugin.py cron-lines` prints for
`outlook-web-auth`. It runs every 30 minutes and opens no browser while the
token has more than 2 hours left (`refresh --force` harvests anyway).

From 2 hours before the expiry, each run asks Outlook for a new token, so
about four runs fit before the old one ends. Outlook's page hands out the
token it has until about 5 minutes before the expiry. The harvest therefore
removes that one token from its own browser profile and loads the page
again, and the page gets a new one with the sign-in it keeps. The refresh
token and the account entries stay. Your own browser is not touched.

While the current token works, a new one is saved only when it expires
later, has all the same mail and calendar rights and is for the same
account. Any other result is `not renewed yet` in the log. The current token
then stays in use and the next run tries again.

`login` saves the page's token with the most rights, and the newest of those,
whatever the file holds: a sign-in can follow a password change or go to
another account. The cron job does not change the account.

| Component | Lifetime | What happens | Recovery |
|---|---|---|---|
| Access token | About 1 hour to about a day, set by Microsoft | From 2 hours before the expiry, each cron run asks for a new one. API calls return 401 only if every run until the expiry fails | The next cron run that gets a token ends the outage |
| SSO cookies | ~90 days | The headless harvest lands on the sign-in page | Run `login` again |

Alerts (to the EA channel, with the bot's credentials): when a headless
harvest fails and the current token has 45 minutes or less left, and when
the SSO cookies are within 7 days of expiry. A harvest that fails earlier
is a line in the log.

`GRAPH_AUTH_METHOD=playwright` in `~/.ea/.env` is no longer read by the
core; the auth source applies whatever the method. Leave it, or remove it.

## Graph or Outlook REST

Many institutions block third-party Graph app registrations
(AADSTS1001010), but the Outlook REST API needs none. If a colleague can
sign in to outlook.office.com in a browser, the harvest gets a working
token. `manual_token()` accepts the Outlook REST audience on purpose, and
`graph_client` routes such a token to `https://outlook.office.com/api/v2.0`
and normalizes the response keys.

1. Run `outlook_web.py login` and sign in to your organization's SSO.
2. The harvest prefers the token with the most mail rights (read, write,
   send), then a Graph token over an Outlook REST one.
3. With `aud: https://outlook.office.com` you are on the REST path:
   everything works except flagged-message detection.
4. With `aud: https://graph.microsoft.com` you have full Graph access.

## Install

As the owner, on the EA host:

```bash
python3 /opt/ea-system/scripts/ea-plugin.py install git:https://github.com/arpg/tacitus-plugin-outlook-web-auth.git@v1.0.0
```

It prints the capabilities and stops: an owner-zone plugin always needs
consent. Read them, then run it again with `--accept-capabilities`. On a
harvest install, add the cron line (above). The auth source needs no
restart: each owner process reads the lock when it authenticates.

Updates: `ea-plugin.py update outlook-web-auth --ref <tag>`.

## Files

| Path | What |
|---|---|
| `~/.ea/auth/manual_token.txt` | the Graph or Outlook REST token: 0600 under mail mediation, 0640 group ea without (`owner_trust.token_file_mode`) |
| `~/.ea-private/playwright-outlook/` | the browser profile with the Outlook SSO cookies (owner only) |
| `~/.ea-private/logs/outlook-web-auth.log` | the harvest's own log |
| `~/.ea-private/logs/plugin-outlook-web-auth-harvest.log` | the cron job's output |

A profile still under `~/.ea/auth/` (an older install) is used while it
passes the owner checks, with a warning; move it with
`outlook_web.py migrate-profile`. The SSO cookie check reads the store
only through owner_trust's checked descriptors, from a private copy.

## Token flow

```
                    ┌────────────────────┐
                    │  Cron (*/30 min)   │
                    └─────────┬──────────┘
                              │
              ┌───────────────▼────────────────┐
              │ ea-plugin.py run-owner          │
              │ outlook-web-auth harvest        │
              └───────────────┬────────────────┘
                              │
              ┌───────────────▼──────────────┐
              │ Over 2 hours left: stop here │
              └───────────────┬──────────────┘
                              │
              ┌───────────────▼──────────────┐
              │ Playwright (headless Chrome) │
              │  persistent browser context  │
              │  reuses SSO cookies (~90d)   │
              └───────────────┬──────────────┘
                              │
                    ┌─────────▼────────┐
                    │ Navigate to       │
                    │ outlook.office365 │
                    │ .com/mail/        │
                    └─────────┬────────┘
                              │
              ┌───────────────▼──────────────┐
              │ Read MSAL token cache from   │
              │ localStorage via JavaScript  │
              └───────────────┬──────────────┘
                              │
              ┌───────────────▼──────────────┐
              │ Still the current token:     │
              │ remove it, load the page     │
              │ again, read the cache again  │
              └───────────────┬──────────────┘
                              │
                   ┌──────────▼─────────┐
                   │ Validate JWT:      │
                   │ - correct audience │
                   │ - same rights      │
                   │ - same account     │
                   │ - later expiry     │
                   │ - >5 min remaining │
                   └──────────┬─────────┘
                              │
                    ┌─────────▼────────┐
                    │ Save to          │
                    │ manual_token.txt │
                    └─────────┬────────┘
                              │
              ┌───────────────▼──────────────┐
              │ Check SSO cookie expiry      │
              │ from the Chromium cookie DB; │
              │ alert if < 7 days            │
              └──────────────────────────────┘
```

## Moving from the core's copy

The pre-release line (v1.2.0 and earlier) carried this code in the core
(`graph_client.get_manual_token`, step 3 of `authenticate`, and
`token_refresh.py` with `--login`, `--check` and `--force`). Tacitus
v0.1.0 removed it. An install on `GRAPH_AUTH_METHOD=playwright` or a
pasted token must install this plugin when it upgrades, or Outlook access
stops when the current token expires:

1. Upgrade Tacitus (INSTALL.md, "Upgrade").
2. Install this plugin (above) and accept its capabilities.
3. In the owner's crontab, replace the `*/30` line that ran
   `token_refresh.py` with the line `ea-plugin.py cron-lines` prints for
   `outlook-web-auth`.
4. Run `outlook_web.py check`, then `scripts/ea-doctor.py`.

The token file and the browser profile keep their paths, so nothing else
moves. `token_refresh.py --login` is now `outlook_web.py login`, and
`--check` is `check`.

## Tests

```bash
EA_CORE_DIR=/path/to/tacitus python3 -m pytest -q -p no:cacheprovider tests
```

The tests use made-up tokens, a scratch EA tree and a scratch
owner-private directory; `test_install.py` installs this working tree
through EA core's `plugin_install` and has `graph_client.authenticate`
take the token from it. `test_renewal.py` runs the harvest in a headless
browser against a local page that caches tokens as MSAL.js does; it is
skipped without Playwright.

## License

AGPL-3.0-only, the license of Tacitus, which this code came from. See
`LICENSE`.
