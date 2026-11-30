# Security policy

M0NSTER is a security tool that runs AI agents against live systems, so a flaw in the cage matters more than an ordinary bug. Thank you for looking.

## What counts as a vulnerability in M0NSTER

Anything that lets an agent, a target or a third party get around a control the README promises, for example:

- reaching a host, port or path outside the confirmed scope lock, or reaching cloud metadata, private addresses or M0NSTER's own gate and dashboard;
- writing or forging the scope lock, the rules of engagement, evidence, the audit chain, an approval, an operator note or a sign-off;
- reading the session vault, the audit key, the dashboard token or the engagement CA key from inside the agent sandbox;
- making a verdict CONFIRMED without its proof condition, or moving a finding to ready without a sealed human sign-off;
- leaking a session secret into the model's context, a report or a notification;
- making a session started by M0NSTER bill an API key instead of the user's Claude plan;
- cross-site, DNS rebinding or token theft against the local dashboard.

Hook mode (no OS sandbox) is documented as weaker than sandbox mode. A bypass that only works in hook mode is still worth reporting, but please say so.

## How to report

Open a private security advisory on the repository you got M0NSTER from ("Security" tab, "Report a vulnerability"), or contact the maintainer, Nipun Dilshan Senevirathne, privately. Please include:

- the M0NSTER version (`m0n version`), Claude Code version (`claude --version`), operating system and cage mode (`m0n doctor`);
- the smallest engagement and command sequence that reproduces it, ideally against `tests/lab_app.py`;
- what you expected the cage to do and what it did.

Please do not test against systems you are not authorised to test, and do not open public issues for unfixed vulnerabilities.

## What to expect

You get an acknowledgement within a week. Confirmed issues are fixed in a release that credits you unless you prefer otherwise. There is no bug bounty for M0NSTER itself.

## Using M0NSTER safely

- Run real engagements on Linux, macOS or WSL2 with the OS sandbox available (`m0n doctor` must show `os-cage` as available).
- Keep the dashboard bound to 127.0.0.1. If you add `dashboard.allowed_hosts`, put it behind your own authentication.
- Never share `.m0nster/secrets/`, `.m0nster/sessions/`, `.m0nster/ca/` or the audit key. `m0n export` leaves them out.
- Test only what you are authorised to test.
