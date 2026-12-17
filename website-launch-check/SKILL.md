---
name: website-launch-check
description: Checks a website against a 20-point launch checklist (secret keys, privacy, HTTPS, Google title/description, share preview, favicon, sitemap, alt text, mobile, contrast, image sizes, speed, broken links, 404, forms, spam, analytics, call to action) and gives PASS/FAIL with fixes. Use when the user wants to check, audit or review a website before launch, or asks "is my website ready?".
---

# Website Launch Check

Run a real scan of the site, then explain the results in plain words and offer to fix the failures one by one.

## 1. Get the site

- Ask for the link if the user did not give one.
- If the site is only a local folder (not online yet), serve it first:
  `python -m http.server 8811` inside that folder, then scan `http://127.0.0.1:8811/`.
  Stop that server when you are done.

## 2. Scan

Run the scanner that comes with this skill (Python 3, no installs needed):

```
python "<this skill folder>/scripts/scan.py" <url> --json launch_report.json
```

If the script can't run (no Python) or says it could not load the site (for example, a sandbox with no internet), tell the user plainly, then check what you can with your own web fetch / browser tools and mark everything else CHECK. Never guess a PASS.

It crawls up to 25 pages of the same site and prints a 20-row table.
Results mean:
- **PASS**: done.
- **FAIL**: must fix before launch.
- **WARN**: should fix, not blocking.
- **CHECK**: the scanner can't judge this alone; you must check it (step 3).
- **N/A**: does not apply to this site.

Never change a scanner result to PASS without checking it yourself.

## 3. Finish the CHECK items yourself

- **Mobile (11)** and **contrast (12)**: if you have the project's source code, read the CSS. Look for fixed widths wider than a phone, tiny tap targets (under 40px), and text colors under 4.5:1 contrast on their background. If you have a browser tool, open the site at 390px wide. If you can do neither, tell the user exactly what to look at on their phone.
- **Speed (14)**: give the user the PageSpeed link from the report. If they paste back the results, fix the red items.
- **JavaScript-built sites (items 2, 3, 15, 17)**: when the report says the page is built with JavaScript, search the source code for the privacy/terms links, the links and the forms, and judge them there.

## 4. Report to the user

Start with the scanner's RESULT line, copying its numbers exactly (never count them yourself). If you changed a CHECK item after checking it in step 3, say so: "...and after my own check, contrast also passes."
Use plain text, no emoji.
Then list the FAIL items first, then the WARN items. For each: what is wrong (one sentence, simple words) and the fix.
If a secret key was found (item 1), put it at the top and tell the user to **rotate that key now** (make a new one and delete the old one), because it is already public. Moving it to the server is not enough.

## 5. Fix (only with the user's OK)

Ask before changing files. Fix one item at a time, smallest change first. After fixing, run the scan again and show the new score.

## Rules

- Do not invent legal text for a business. For privacy or terms, make a clear draft and tell the user to review it.
- Do not add tracking or cookie banners the user did not ask for.
- Public browser keys (Firebase `AIza...`, Stripe `pk_live_...`) are not secrets. Do not tell the user to hide them.
