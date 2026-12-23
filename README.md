# Farmer First DMS - server edition

Node.js 22+ and SQLite. No npm packages, nothing to install.

## Run
    npm start            # or: node --experimental-sqlite --no-warnings server.js
Open http://localhost:3000

First start creates the Owner (E001) with a random temporary password. It is printed in the console and saved to data/FIRST_LOGIN.txt. Log in, set a new password, delete that file. The database starts empty (no demo data). Add employees under Employees, then issue each one a temporary password (they must change it at first login).

## Environment
PORT (3000), HOST, DATA_DIR (./data), COOKIE_SECURE=1 (set when behind HTTPS), TZ_OFFSET_MIN (330).

## Docker
    docker build -t ffdms . && docker run -d -p 3000:3000 -v ffdata:/data ffdms

## Production notes
- Use HTTPS (see Caddyfile.example). Phone camera and GPS only work on HTTPS.
- Backups: a daily snapshot goes to data/backups (last 14 kept). Owner can also download a full export. Copy data/ off the machine regularly.
- Security: scrypt-hashed passwords, HttpOnly session cookie, lockout after 5 failures, CSRF header, rate limiting. Permissions are enforced on the server (role write rules, salary and audit data never sent to unauthorised roles), not just hidden in the screen.
- Concurrent edits: optimistic versioning; the later editor is warned and the server copy is kept.
- Limits: single process and SQLite suit a dealership team (tens of users). Photos are stored in the database. Farmer mobile uniqueness is checked in the app only.

## Working without a network (server edition)

- Entries and photos made with no signal are saved on the phone (browser storage) and sent automatically when the signal returns, even if the tab was closed in between. A red bar shows how many changes are waiting.
- `server.js` serves `/sw.js`, a small service worker that keeps a copy of the app page so it opens with no signal. After updating `server.js`, restart the service (`systemctl restart ffdms`). The service worker needs HTTPS (or localhost).
- Opening the app with no signal works while the person is still within the automatic sign-out time and has not signed out. Signing in always needs a connection.
- Each phone keeps a few spare record numbers (enquiry, quotation, follow-up and similar) so new records can be created offline.
