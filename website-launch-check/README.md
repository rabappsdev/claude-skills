# Website Launch Check (free Claude skill)

Before you share your new website, let Claude check it against a 20-point launch checklist.
You get PASS / FAIL for each item, with the fix.

**What it checks:** secret keys left in the code, privacy policy, terms, HTTPS, Google title and description, Facebook/Messenger share preview, favicon, sitemap and robots, image alt text, mobile layout, text contrast, heavy images, speed, broken links, 404 page, form validation, spam protection, analytics, call to action.

The scan is done by a small Python script (standard library only, nothing to install). It only visits your own site, like a normal visitor.

## Install (Claude Code)

1. Download this folder (green **Code** button > **Download ZIP**, then unzip).
2. Copy the `website-launch-check` folder into your skills folder:
   - Windows: `C:\Users\<you>\.claude\skills\`
   - Mac / Linux: `~/.claude/skills/`

Then restart Claude Code. You need Python 3 on your computer.

## Install (Claude app / claude.ai)

1. Turn on code execution: **Settings > Capabilities** > "Code execution and file creation" (may be called "Create and edit files").
2. Zip the `website-launch-check` folder (the zip must contain the folder itself, not just the files inside it).
3. Upload it: **Plugins** (or **Customize > Skills**) > **Add** / **+** > **Upload**. Menu names change sometimes; look for "Upload skill" or "Upload plugin".

Works best in Claude Code. In the Claude app the scan runs in Claude's sandbox; if the sandbox can't reach your site, Claude will tell you and check what it can another way.

## Use

Tell Claude:

> Check my website before launch: https://your-site.com

For a site that is not online yet, open Claude Code in the site's folder and say:

> Check this website before launch.

## Example result

```
| 1  | Secret keys not exposed | FAIL | OpenAI key (sk-pro...789) | Move it to the server and rotate it now |
| 6  | Title and description   | FAIL | Title: "React App" ...     | Title = who you are + what you offer   |
| 9  | Sitemap and robots      | PASS | robots.txt OK, sitemap.xml OK |                                    |
```

## Notes

- Results marked **CHECK** need a human or Claude look (mobile layout, contrast, speed). The skill tells Claude how.
- This is a helper, not a legal or security audit.

Made by RabApps Dev. Free to use and share.
