# M0NSTER Session Copier

A small Chrome extension that copies the session of **your own test account** on the site in the
current tab, ready for M0NSTER's session vault.

It reads:
- the cookies Chrome would send to the current address, including HttpOnly ones, as one `Cookie` header;
- bearer tokens the page keeps in localStorage or sessionStorage (JWTs, including ones inside JSON, and values stored under keys such as `access_token`).

Nothing is sent anywhere. The only output is your clipboard. Chrome asks your permission for each
site the first time you read it.

## Install

1. Unzip `m0nster-session-copier.zip`.
2. Open `chrome://extensions` and switch on **Developer mode** (top right).
3. Click **Load unpacked** and choose the `m0nster-session-copier` folder.
4. Pin it: click the puzzle icon in Chrome's toolbar, then the pin next to **M0NSTER Session Copier**.

## Use

1. Log in to the target with your test account (for example alice).
2. Click the extension icon, type the session name, click **Read this site's session** and allow access for the site.
3. Click **Copy m0n command** and paste it into a terminal inside your engagement folder:
   `m0n session add 'alice' --bearer '...' --cookie '...'`
   Or copy the cookie and the token separately and paste them into the dashboard:
   Rules of engagement, Session vault, Add a session.
4. Log out, log in as your second account (bob), and repeat with the name bob.

Use it only on accounts you own. Session cookies and tokens are passwords: do not paste them into
chats, tickets or reports.

Made for M0NSTER by Nipun Dilshan Senevirathne.
