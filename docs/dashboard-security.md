# How access to the dashboard is protected

The studio dashboard shows who is playing, who was flagged and why. This page says, in plain
words, who can open it, what protects that, and what is not covered yet.

The dashboard stays server-rendered HTML and CSS. That is a security choice, not a
shortcut: a page that runs no script has nothing for an injected script to hook into, and
the browser is told to refuse any script, inline style or outside resource anyway. The
work described here went into sign-in and access instead.

One page is the exception: the match replay (`docs/match-replay.md`) draws a moving
picture, which needs a script. That page alone allows one script file, served by the
dashboard itself, and its one request for the recording. Inline script, inline style and
anything from another host stay refused there too, and every other page still allows no
script at all.

The pages that use a passkey (adding one, signing in with one, confirming with one) are the
second exception. A passkey is asked for through the browser, and only script can ask. Those
pages allow one small script file of the dashboard's own, which passes the request to the
browser and the browser's answer back into the form. It decides nothing: the request is
made and the answer is checked on the server.

## Accounts

- Every person has their own account in their studio: a user name and a password. Accounts
  of one studio do not exist in another, and every page and query is limited to the studio
  of the signed-in account.
- There are no default accounts and no default passwords.
- The first admin of a studio is created on the PC that runs the gateway:
  `carthago-gateway dashboard-user add-admin -data DIR -tenant ID -name NAME`. It prints a
  link that works once, for 24 hours. Whoever opens it chooses the password.
- Further users are invited by an admin under **Users**. An invite is also a one-time link
  (72 hours) that the admin passes on by hand. There is no email service, so no mail server
  ever holds a link.
- An admin can change a role, sign a user out, make a password-reset link, reset a lost
  second factor (authenticator app and passkeys together) and disable an account. A new
  reset link ends the earlier ones for that account, and using one ends the rest, so only
  the newest link ever works. Accounts are disabled, not deleted, so the audit
  log keeps its names. Nobody can change their own role or disable themselves, so a studio
  cannot lose its last admin by accident.

## Passwords

- Stored only as argon2id hashes (64 MiB of memory, 3 passes), each with its own salt. The
  password itself is never written to the database or to a log.
- At least 12 characters. Common passwords, repeated patterns, and passwords that contain
  the user name, the studio name or the product name are refused.
- Changing a password signs out every other browser of that account.

## Two-factor sign-in

- Any authenticator app works (TOTP, RFC 6238: 6 digits, 30 seconds). The QR code on the
  setup page is drawn by the dashboard itself; no outside service sees the secret.
- Each code is accepted once, so a code read over someone's shoulder cannot be used again.
- Setting it up gives 10 recovery codes for a lost phone. Each works once.
- An admin can require two-factor sign-in for the whole studio. Accounts without it are
  then held at the setup page until they have it, and cannot turn it off.
- The authenticator secret is stored encrypted, the recovery codes as keyed hashes. The key
  for both is in a file next to the database (`dashboard-secret.key`), so a copy of the
  database alone gives neither.

## Passkeys

- Under **Account** a user can add passkeys: a security key, or the fingerprint, face or PIN
  unlock of a phone or computer (WebAuthn). Up to 10 per account, each with a name.
- A passkey is a second step after the password, like an authenticator code, and counts as
  two-factor sign-in for the studio rule. It cannot be phished the way a code can: the
  browser only uses it at the address it was made for.
- The dashboard asks the device to check the person (PIN or biometric) every time, accepts
  an answer only to the one request it last made in that browser session and only once,
  and checks that the answer was made for this dashboard's address. It stores the public half of the key only. No vendor certificate is
  asked for, so the dashboard does not learn the make of the device.
- A passkey belongs to one address. One made at `watchdog.studio.example` does not work at
  another name or at an IP address, and the sign-in page says so instead of offering it.
  Browsers offer passkeys over HTTPS or on `localhost` only.
- Adding or removing one asks for the password again, signs out the other browsers of the
  account, and is written to the audit log. The last second factor cannot be removed
  while the studio requires two-factor sign-in.
- This part is built on the Go standard library; no library was added for it.
- **What was tested:** every check above runs in the automated tests against a software
  authenticator written for them (ES256, Ed25519 and RS256 keys). Adding a passkey,
  signing in with it and confirming a change with it were also run once by hand in
  headless Chrome 157 with Chrome's built-in virtual authenticator, at
  `http://localhost`. **What was not:** no real security key, phone or Windows Hello, no
  Firefox or Safari, and no HTTPS address behind a proxy. Do one sign-in with the device
  and at the address the studio will use before relying on it.

## Asking for the password again

- Anything that changes something for the studio (bans, the shadow pool, users and roles,
  the known-cheat list, economy limits, community review settings, maps, drivers, SDK
  settings, downloading the audit log, adding or removing a passkey) needs a password that
  was typed within the last 15 minutes (`-dashboard-reauth-window`). Signing in counts.
- After that the dashboard shows a short page that asks for the password and, when the
  account has one, a passkey, an authenticator code or a recovery code. Then it carries
  out the action that was waiting; nothing has to be filled in again, except a file upload.
- Wrong answers count toward the same lockout as wrong sign-ins, also when the password
  was right and the code was not, and each confirmation is in the audit log.
- New actions are covered without anyone remembering to: every request that changes
  something is held unless it is on a short list in the code, and a test fails when a new
  one is neither held nor listed. The list: signing out, the account's own password,
  authenticator and session pages (which ask for the password themselves), a reviewer's
  label on a session, and the state of a player report.
- The demo login has no password, so it is not asked. It is a reviewer on one PC and
  cannot reach the admin actions (see below).

## Roles

| Role | Can do |
| --- | --- |
| Read-only | See every page of their studio |
| Reviewer | The same, plus review actions on sessions |
| Admin | The same, plus manage users, set the two-factor rule, read, check and download the audit log |

Community review (`docs/community-review.md`): deciding a case and adding a calibration case
need the reviewer role; its settings need the admin role. Map lines and pictures, economy
limits, the shadow pool's period and who may propose known cheats need the admin role.

The role is checked on the server for every page and every action, and read from the account
on every request. A changed role or a disabled account takes effect on the next click.

## Sessions

- Signing in gives the browser a random session id in a cookie that script cannot read and
  that is only sent to the dashboard itself. The session lives on the server, which stores
  only a hash of the id, so it can be ended there at any time.
- A session ends after 30 minutes without activity and at the latest 12 hours after signing
  in. Both can be changed with gateway flags.
- The session id is replaced at every sign-in and whenever the way the account signs in
  changes (password, two-factor).
- Under **Account** a user sees their signed-in browsers, can sign out any one of them, or
  all of them at once.
- An account can be signed in on five browsers at a time (`-dashboard-max-sessions`). A
  sixth sign-in ends the one that was used least recently, and the audit log says so.
- A session that timed out is removed from the database, not only refused.

## Guessing and probing

- Five wrong attempts lock an account for a minute, and every further wrong attempt doubles
  the lock, up to an hour. Wrong two-factor codes count the same way.
- An address that fails 20 times in 10 minutes is refused for the rest of those 10 minutes.
- Locking somebody else out on purpose does not reach them where they work. An address the
  account signed in from completely (second step included) in the last 30 days is counted
  on its own: failures from elsewhere lock the account for everybody else, not for that
  address. That address still has the same five attempts, so it gains nobody extra
  guesses. A user who is locked out from a new address has to wait or ask an admin.
- The limits are written to the database, so restarting the gateway does not lift a lock
  or hand out fresh attempts. When the table is full, the oldest counts that block nobody
  go first; a flood of made-up names or addresses does not lift the locks in force.
- A wrong password, an unknown user, an unknown studio and a disabled account all get the
  same answer and take about the same time, so the sign-in page does not reveal which user
  names exist.

## Audit log

- Every sign-in, failed attempt, lockout, invite, role change, password or two-factor change
  and every other action that changes something is recorded with who did it, when, and from
  which address. Admins read it under **Audit log**.
- The log can only be added to. The dashboard has no way to change or delete an entry, the
  database refuses it too, and each entry carries a fingerprint of the one before it.
- **Seal.** Each entry also carries a seal made with the gateway's key file
  (`dashboard-secret.key`), which is not in the database. Somebody who edits the database
  file and recomputes every fingerprint after the change still cannot make the seals.
  The command-line tools that write to the log (bans, shadow pool, known cheats and the
  rest) seal their entries the same way when the key file is beside the database.
- **Journal.** Every entry is also appended to plain files outside the database, one per
  month, in `DATA/audit-journal` (`-dashboard-audit-journal DIR`, or `off`). Put that
  directory on another disk, or ship the files to a log server or write-once storage: an
  entry that was cut from the end of the database, or the whole database swapped for an
  older copy, shows as soon as the two are compared. The gateway only ever adds to these
  files and never deletes one.
- **Check.** The **Audit log** page checks all of it on request: every fingerprint, every
  seal, and the database against the journal, and names the first entry that does not
  hold. The same check runs without the dashboard, and without writing anything:
  `carthago-gateway dashboard-audit verify -tenant ID -data DIR`. It exits 0 when the log
  holds and 1 when it does not, so it can run on a schedule.
- **Download.** An admin can download the whole log as a file (one JSON entry per line).
  The last line seals the file; `carthago-gateway dashboard-audit verify-export -file FILE
  -data DIR` says whether a file is complete and unchanged. The download is itself
  recorded.
- **Retention.** By default nothing is removed. With `-dashboard-audit-retention` (for
  example `8760h` for a year) entries older than that are removed from the database once
  they are safely in the journal; retention needs the journal. A sealed record of how far
  the removal went stays behind, so "removed by retention" and "removed by somebody"
  remain different things to the check, and each removal is an entry of its own.

## Browser and network

- Every form that changes something carries a secret token tied to the session, and requests
  from other sites are refused, so another web page cannot act in a signed-in user's name.
  That includes the sign-in forms, the demo one too.
- Away from the gateway PC the dashboard has to be told the name it is opened under
  (`-dashboard-host watchdog.studio.example`), and the gateway does not start it
  otherwise. Requests under any other name are refused, so the links the dashboard hands
  out (invites, resets) and the address passkeys belong to cannot be pointed elsewhere by
  a forged `Host` header.
- The browser is instructed to run no script (on the match replay page: only the
  dashboard's own script file), load nothing from other hosts, never show the dashboard
  inside another page, send no referrer, and keep no copy of a page.
- Away from the gateway PC the dashboard requires HTTPS: the gateway does not start a
  dashboard on a network address in plain HTTP. Give it a certificate
  (`-dashboard-tls-cert`, `-dashboard-tls-key`) or put it behind a proxy that terminates TLS
  (`-dashboard-secure-cookie`, and `-dashboard-trusted-proxy` so the real client address is
  used for limits and the audit log).

## The demo login

For trying the product on one PC there is still a shared studio key (studio `demo`, key
`demo-dashboard-key`). It is deliberately weak, so it is fenced in:

- it works only when the dashboard listens on the PC itself (loopback), only for requests
  made from that PC, and the gateway does not start a network-facing dashboard with it;
- it works only while the studio has no user account. Once the first admin exists it is off
  for that studio for good, and any demo session ends;
- it acts as a reviewer: no user management, no audit log;
- its form carries the same token as every other form. A script that posts the key
  without first loading the sign-in page has to say that it is not a web page of another
  site (`Sec-Fetch-Site: same-origin`, as the project's own scripts do);
- every page shows a **Demo login** mark while it is in use.

## Not covered yet

- **No email.** Invites and reset links are passed on by hand. A user who forgets their
  password needs an admin; an admin with no second admin needs the gateway command line.
- **No single sign-on** (SAML, OIDC).
- **Passkeys are a second step, not a replacement for the password,** and were not tried
  with a real device (see Passkeys).
- **Sign-in limits are per gateway.** They survive a restart, but two gateways on two
  databases do not share them.
- **Lockout from a new place.** A user whose account is being locked on purpose can still
  sign in from an address they used in the last 30 days, not from a new one. Behind one
  shared address (an office proxy, a VPN exit) the attacker and the user look the same.
- **Changing one's own password does not count as typing it again** for the 15 minutes
  above; the next studio action asks.
- **The key file matters more than before.** If `dashboard-secret.key` is lost or replaced,
  passwords still work, every user has to set up two-factor again (an admin or the
  command line resets it), and the audit check reports the entries sealed with the old
  key as not carrying this gateway's seal, because it can no longer tell them from forged
  ones. If someone copies both the database and the key file, they can read the
  authenticator secrets and seal entries of their own. Back the file up with the database
  and protect both the same way.
- **What the audit check cannot see.** Someone who has the database, the key file and the
  journal, all three writable, can rewrite all three. Keeping the journal somewhere the
  gateway PC's administrator cannot write (a log server, write-once storage) is what
  closes that, and shipping it there is left to the studio: the gateway writes the files,
  it does not send them. The journal is brought up to date when the dashboard writes its
  next entry or runs the check, so an entry made by a command-line tool can be missing
  from it for a while; the check says how many are.
- **Journal files are not rotated away.** There is one file per month and the gateway never
  deletes one. Removing old files is the studio's decision.
- **Passwords are not checked against breach lists**, only against a built-in list of common
  ones. A breach-list check needs either a download of several gigabytes or a call to an
  outside service; neither is built.
- **No certificate helper for the dashboard.** HTTPS needs a certificate you bring, or a
  proxy.
- **Reviewer actions.** Labelling a session (the "Reviewer label" card, see
  `docs/oracle.md`), and everything about bans (`docs/enforcement.md`): banning for a time
  or, on strong evidence, without an end; confirming or lifting a ban; approving or
  rejecting a proposed ban; deciding an appeal. Each needs the reviewer role, is recorded
  under the signed-in account's name and is written to the audit log. Banning without an
  end on evidence that is not strong needs the admin role and a written reason, and is
  audited as `ban.override`. An appeal is decided by somebody other than the person who
  made or confirmed the ban; an admin may decide any, and the audit log says when the
  admin was that person. A read-only account sees all of it and cannot change it.
