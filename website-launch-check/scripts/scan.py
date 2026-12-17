#!/usr/bin/env python3
"""Website Launch Check - scanner.

Usage:
    python scan.py https://your-site.com [--max-pages 25] [--json report.json]

Only the Python standard library is used. Nothing is installed and nothing is
sent anywhere except normal page requests to the site being checked.
"""
import argparse
import json
import re
import ssl
import sys
import time
import uuid
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse, urldefrag
from urllib.request import Request, urlopen

UA = "Mozilla/5.0 (compatible; WebsiteLaunchCheck/1.0)"
TIMEOUT = 15
BIG_IMAGE = 300 * 1024

# Real secret formats. Public browser keys (Firebase "AIza...", Stripe "pk_")
# are NOT secrets and are not flagged as FAIL.
SECRET_PATTERNS = [
    ("OpenAI key", r"sk-(?:proj-)?[A-Za-z0-9_\-]{20,}"),
    ("Anthropic key", r"sk-ant-[A-Za-z0-9_\-]{20,}"),
    ("Stripe secret key", r"(?:sk|rk)_live_[A-Za-z0-9]{16,}"),
    ("GitHub token", r"gh[pousr]_[A-Za-z0-9]{30,}"),
    ("Slack token", r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    ("AWS access key", r"AKIA[0-9A-Z]{16}"),
    ("Private key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ("Service account key", r"\"private_key\"\s*:\s*\"-----BEGIN"),
    ("SendGrid key", r"SG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}"),
]
ANALYTICS = ["googletagmanager.com", "gtag(", "google-analytics.com", "plausible.io",
             "static.cloudflareinsights.com", "umami", "clarity.ms", "connect.facebook.net",
             "fbq(", "hotjar", "posthog", "mixpanel", "segment.com", "vercel/insights",
             "va.vercel-scripts", "goatcounter", "simpleanalytics"]
TRACKING = ["googletagmanager.com", "google-analytics.com", "connect.facebook.net", "fbq(",
            "hotjar", "clarity.ms", "doubleclick.net", "googlesyndication.com", "mixpanel",
            "segment.com", "posthog"]
SPAM_GUARDS = ["recaptcha", "hcaptcha", "turnstile", "honeypot", "hp_field", "website_url",
               "data-netlify-honeypot", "netlify-honeypot", "friendlycaptcha", "altcha"]
PLACEHOLDER_TITLES = {"react app", "vite + react", "vite + react + ts", "home", "untitled",
                      "document", "my website", "index", "create next app", "vite app",
                      "new website", "website"}


class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self._in_title = False
        self.metas = []
        self.links = []          # <link>
        self.anchors = []        # (href, text)
        self._a = None
        self.imgs = []           # attrs
        self.scripts = []        # src
        self.inline_js = []
        self._in_script = False
        self.forms = []          # list of dict
        self._form = None
        self.text = []
        self.buttons = []

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "meta":
            self.metas.append(a)
        elif tag == "link":
            self.links.append(a)
        elif tag == "a":
            self._a = [a.get("href", ""), ""]
        elif tag == "img":
            self.imgs.append(a)
        elif tag == "script":
            self._in_script = True
            if a.get("src"):
                self.scripts.append(a["src"])
        elif tag == "form":
            self._form = {"attrs": a, "inputs": [], "html": ""}
        elif tag in ("input", "textarea", "select") and self._form is not None:
            self._form["inputs"].append(dict(a, _tag=tag))
        elif tag == "button":
            self.buttons.append("")
        if self._form is not None:
            self._form["html"] += " " + tag + " " + " ".join("%s=%s" % kv for kv in a.items())

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag == "a" and self._a is not None:
            self.anchors.append((self._a[0], self._a[1].strip()))
            self._a = None
        elif tag == "script":
            self._in_script = False
        elif tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        if self._in_script:
            self.inline_js.append(data)
            return
        if self._a is not None:
            self._a[1] += data
        if self.buttons and data.strip():
            self.buttons[-1] = (self.buttons[-1] + " " + data.strip()).strip()
        if data.strip():
            self.text.append(data.strip())


def fetch(url, method="GET", follow=True):
    """Returns (status, final_url, headers, body_bytes). status 0 = network error."""
    ctx = ssl.create_default_context()
    req = Request(url, method=method, headers={"User-Agent": UA, "Accept": "*/*"})
    try:
        if not follow:
            import http.client
            p = urlparse(url)
            conn_cls = http.client.HTTPSConnection if p.scheme == "https" else http.client.HTTPConnection
            kw = {"timeout": TIMEOUT}
            if p.scheme == "https":
                kw["context"] = ctx
            c = conn_cls(p.netloc, **kw)
            c.request(method, p.path or "/", headers={"User-Agent": UA})
            r = c.getresponse()
            return r.status, url, {k.lower(): v for k, v in r.getheaders()}, b""
        with urlopen(req, timeout=TIMEOUT, context=ctx) as r:
            body = r.read(6_000_000) if method == "GET" else b""
            return r.status, r.geturl(), {k.lower(): v for k, v in r.headers.items()}, body
    except HTTPError as e:
        try:
            body = e.read(500_000)
        except Exception:
            body = b""
        return e.code, url, {k.lower(): v for k, v in (e.headers or {}).items()}, body
    except (URLError, OSError, ValueError) as e:
        return 0, url, {"error": str(e)}, b""


def text_of(body, headers):
    ct = headers.get("content-type", "")
    m = re.search(r"charset=([\w\-]+)", ct)
    enc = m.group(1) if m else "utf-8"
    try:
        return body.decode(enc, "replace")
    except LookupError:
        return body.decode("utf-8", "replace")


def same_site(u, root):
    return urlparse(u).netloc.lower() == urlparse(root).netloc.lower()


def meta(p, key):
    for m in p.metas:
        if m.get("name", "").lower() == key or m.get("property", "").lower() == key:
            return m.get("content", "").strip()
    return ""


def crawl(start, max_pages):
    pages = {}
    queue = [start]
    seen = set()
    while queue and len(pages) < max_pages:
        u = urldefrag(queue.pop(0))[0]
        if u in seen:
            continue
        seen.add(u)
        st, final, h, body = fetch(u)
        if st != 200 or "html" not in h.get("content-type", "html"):
            continue
        html = text_of(body, h)
        p = Page()
        try:
            p.feed(html)
        except Exception:
            pass
        pages[final] = (p, html, h)
        for href, _ in p.anchors:
            if not href or href.startswith(("mailto:", "tel:", "javascript:", "#", "sms:")):
                continue
            nu = urldefrag(urljoin(final, href))[0]
            if same_site(nu, start) and nu not in seen and not re.search(r"\.(pdf|zip|jpg|jpeg|png|gif|webp|svg|mp4|mp3)$", nu, re.I):
                queue.append(nu)
    return pages


def result(num, name, status, detail, fix=""):
    return {"num": num, "item": name, "status": status, "detail": detail, "fix": fix}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--max-pages", type=int, default=25)
    ap.add_argument("--json", default="")
    a = ap.parse_args()
    start = a.url if "://" in a.url else "https://" + a.url
    if not start.endswith("/") and urlparse(start).path == "":
        start += "/"

    t0 = time.time()
    pages = crawl(start, a.max_pages)
    if not pages:
        print("Could not load %s. Check the link (and that the site is running)." % start)
        sys.exit(2)
    home_url = next(iter(pages))
    home, home_html, home_h = pages[home_url]
    all_html = "\n".join(v[1] for v in pages.values())
    lower_all = all_html.lower()
    R = []

    # 1 secrets (HTML + same-site JS files)
    js_text = all_html
    js_urls = set()
    for p, _, _ in pages.values():
        for s in p.scripts:
            js_urls.add(urljoin(home_url, s))
    for u in list(js_urls)[:40]:
        if same_site(u, start):
            st, _, h, b = fetch(u)
            if st == 200:
                js_text += "\n" + text_of(b, h)
    found = []
    for label, pat in SECRET_PATTERNS:
        for m in re.finditer(pat, js_text):
            v = m.group(0)
            found.append("%s (%s...%s)" % (label, v[:6], v[-3:]))
    found = sorted(set(found))
    R.append(result(1, "Secret keys not exposed", "FAIL" if found else "PASS",
                    "; ".join(found[:5]) if found else "No secret-key patterns in HTML or %d JS files. (Public browser keys like Firebase AIza... are normal.)" % len(js_urls),
                    "Move these keys to the server (environment variable / secret manager) and rotate them NOW, because they are already public." if found else ""))

    # 2/3 privacy + terms
    hrefs = [(h.lower(), t.lower()) for p, _, _ in pages.values() for h, t in p.anchors]
    has_priv = any("privacy" in h or "privacy" in t or "patakaran" in t for h, t in hrefs)
    has_terms = any(("terms" in h or "terms" in t or "tos" in h or "conditions" in t) for h, t in hrefs)
    has_form = any(p.forms for p, _, _ in pages.values())
    spa = len(hrefs) < 3 and (home.scripts or any(len(j) > 2000 for j in home.inline_js))
    js_note = " The page is built with JavaScript, so links/forms may only appear after it runs: check in the source code or in a browser."
    R.append(result(2, "Privacy policy", "PASS" if has_priv else ("FAIL" if has_form else ("CHECK" if spa else "WARN")),
                    "Link found." if has_priv else ("No privacy link, but the site has a form that collects data." if has_form else "No privacy link found." + (js_note if spa else "")),
                    "" if has_priv else "Add a Privacy page: what data you collect, why, who you share it with, how to contact you. Link it in the footer."))
    R.append(result(3, "Terms of use", "PASS" if has_terms else ("CHECK" if spa else "WARN"),
                    "Link found." if has_terms else "No terms link found." + (js_note if spa else ""),
                    "" if has_terms else "Add simple Terms (booking, payment, cancellation rules) if you sell or take bookings."))

    # 4 https
    p0 = urlparse(home_url)
    https_ok = p0.scheme == "https"
    redir = ""
    if https_ok:
        st, _, h, _ = fetch("http://" + p0.netloc + "/", follow=False)
        if st in (301, 302, 307, 308) and h.get("location", "").startswith("https://"):
            redir = "http redirects to https."
        elif st == 0:
            redir = "http port not reachable (fine)."
        else:
            redir = "http:// does NOT redirect to https (status %s)." % st
    if p0.hostname in ("localhost", "127.0.0.1", "::1"):
        R.append(result(4, "HTTPS", "CHECK", "Local test address. Check again on the real link after you publish."))
    else:
      R.append(result(4, "HTTPS", "PASS" if https_ok and "NOT" not in redir else ("WARN" if https_ok else "FAIL"),
                    ("https OK. " + redir) if https_ok else "Site loads over plain http.",
                    "" if https_ok and "NOT" not in redir else "Turn on HTTPS / force redirect in your hosting settings (free on most hosts)."))

    # 5 cookie notice
    tracking = [t for t in TRACKING if t in lower_all]
    consent = any(w in lower_all for w in ["cookie", "consent", "cookiebot", "onetrust", "termly"])
    if not tracking:
        R.append(result(5, "Cookie notice", "N/A", "No tracking/ads scripts found, so no cookie banner is needed."))
    else:
        R.append(result(5, "Cookie notice", "PASS" if consent else "FAIL",
                        "Tracking found: %s. %s" % (", ".join(tracking), "Cookie/consent text found." if consent else "No cookie notice found."),
                        "" if consent else "Add a short cookie notice with a way to decline, or use cookieless analytics."))

    # 6 title + description
    title = re.sub(r"\s+", " ", home.title).strip()
    desc = meta(home, "description")
    bad_title = (not title) or title.lower() in PLACEHOLDER_TITLES
    st6 = "FAIL" if bad_title or not desc else ("WARN" if len(title) > 65 or len(desc) > 170 or len(desc) < 50 else "PASS")
    R.append(result(6, "Title and description", st6,
                    'Title: "%s" (%d chars). Description: %s' % (title, len(title), ('"%s" (%d chars)' % (desc[:90], len(desc))) if desc else "MISSING"),
                    "" if st6 == "PASS" else "Title = who you are + what you offer (under 60 chars). Description = 1-2 sentences, 120-160 chars."))

    # 7 share preview
    og = {k: meta(home, k) for k in ("og:title", "og:description", "og:image")}
    miss = [k for k, v in og.items() if not v]
    img_ok = ""
    if og["og:image"]:
        st, _, _, _ = fetch(urljoin(home_url, og["og:image"]), method="HEAD")
        if st not in (200, 405):
            miss.append("og:image (broken link, status %s)" % st)
    R.append(result(7, "Share preview (Facebook/Messenger)", "PASS" if not miss else "FAIL",
                    "All share tags set." if not miss else "Missing: " + ", ".join(miss),
                    "" if not miss else "Add og:title, og:description and a 1200x630 og:image."))

    # 8 favicon
    fav = any("icon" in l.get("rel", "").lower() for l in home.links)
    if not fav:
        st, _, _, _ = fetch(urljoin(home_url, "/favicon.ico"), method="HEAD")
        fav = st == 200
    R.append(result(8, "Favicon", "PASS" if fav else "FAIL", "Found." if fav else "No favicon.",
                    "" if fav else "Add a favicon (32x32 png + apple-touch-icon 180x180)."))

    # 9 robots + sitemap
    rs, _, rh, rb = fetch(urljoin(home_url, "/robots.txt"))
    ss_, _, sh, sb = fetch(urljoin(home_url, "/sitemap.xml"))
    robots_ok = rs == 200 and "html" not in rh.get("content-type", "")
    sitemap_ok = ss_ == 200 and (b"<urlset" in sb or b"<sitemapindex" in sb)
    blocks_all = robots_ok and re.search(r"(?im)^\s*disallow:\s*/\s*$", text_of(rb, rh)) is not None
    noindex = "noindex" in meta(home, "robots").lower() or "noindex" in home_h.get("x-robots-tag", "").lower()
    st9 = "FAIL" if blocks_all or noindex else ("PASS" if robots_ok and sitemap_ok else "WARN")
    d9 = "robots.txt %s, sitemap.xml %s." % ("OK" if robots_ok else "missing", "OK" if sitemap_ok else "missing")
    if blocks_all:
        d9 += " robots.txt BLOCKS the whole site (Disallow: /)."
    if noindex:
        d9 += " Page is set to noindex (Google will not show it)."
    R.append(result(9, "Sitemap and robots", st9, d9, "" if st9 == "PASS" else "Add robots.txt + sitemap.xml; remove noindex / Disallow: / before launch."))

    # 10 alt text
    imgs = [(u, i) for u, (p, _, _) in pages.items() for i in p.imgs]
    no_alt = [i.get("src", "")[-40:] for _, i in imgs if "alt" not in i]
    R.append(result(10, "Image alt text", "PASS" if not no_alt else ("WARN" if len(no_alt) <= 2 else "FAIL"),
                    "%d images, %d without alt%s" % (len(imgs), len(no_alt), (": " + ", ".join(no_alt[:4])) if no_alt else "."),
                    "" if not no_alt else "Add a short alt text describing each image (alt=\"\" for pure decoration)."))

    # 11 mobile
    vp = meta(home, "viewport")
    R.append(result(11, "Mobile layout", "CHECK" if vp else "FAIL",
                    ("viewport tag OK. Open the site on a real phone: no sideways scroll, buttons big enough, text readable without zoom.") if vp else "No viewport meta tag: the site will look tiny on phones.",
                    "" if vp else 'Add <meta name="viewport" content="width=device-width, initial-scale=1">.'))

    # 12 contrast
    R.append(result(12, "Text contrast", "CHECK", "Needs a visual check: light-gray text on white is the usual problem. Ask Claude to check text colors against WCAG AA (4.5:1)."))

    # 13 image weight
    big = []
    for u in list({urljoin(pu, i.get("src", "")) for pu, i in imgs if i.get("src") and not i.get("src", "").startswith("data:")})[:40]:
        st, _, h, _ = fetch(u, method="HEAD")
        try:
            n = int(h.get("content-length", "0"))
        except ValueError:
            n = 0
        if n > BIG_IMAGE:
            big.append("%s (%d KB)" % (u.rsplit("/", 1)[-1][:40], n // 1024))
    R.append(result(13, "Image sizes", "PASS" if not big else "FAIL",
                    "No image over 300 KB." if not big else "Heavy: " + ", ".join(big[:5]),
                    "" if not big else "Resize to the shown size and convert to WebP (usually 5-10x smaller)."))

    # 14 speed
    R.append(result(14, "Speed test", "CHECK", "Run https://pagespeed.web.dev/analysis?url=%s and give the red items to Claude." % home_url))

    # 15 broken links
    checked, broken = set(), []
    for pu, (p, _, _) in pages.items():
        for href, txt in p.anchors:
            if not href or href.startswith(("mailto:", "tel:", "javascript:", "#", "sms:")):
                continue
            u = urldefrag(urljoin(pu, href))[0]
            if u in checked or len(checked) >= 80:
                continue
            checked.add(u)
            if u in pages:
                continue
            st, _, _, _ = fetch(u, method="HEAD")
            if st in (405, 403, 0, 501):
                st, _, _, _ = fetch(u)
            if st == 0 or st >= 400:
                if st in (403, 429, 999) and not same_site(u, start):
                    continue  # social sites block bots; not really broken
                broken.append("%s -> %s" % (u[:70], st or "no response"))
    R.append(result(15, "Broken links", ("CHECK" if spa else "PASS") if not broken else "FAIL",
                    ("%d links checked, none broken." % len(checked) + (js_note if spa else "")) if not broken else "; ".join(broken[:6]),
                    "" if not broken else "Fix or remove these links."))

    # 16 404 page
    st, _, h, b = fetch(urljoin(home_url, "/this-page-does-not-exist-" + uuid.uuid4().hex[:8]))
    body = text_of(b, h).lower()
    if st == 404 and "<a " in body and len(re.sub(r"<[^>]+>", "", body).strip()) > 40:
        R.append(result(16, "404 page", "PASS", "Missing pages return a real 404 page with a link back."))
    elif st == 404:
        R.append(result(16, "404 page", "WARN", "Missing pages return 404, but the page has no link back to the site (looks like a bare server error).",
                        "Make a friendly 404 page: 'Page not found' + a Home button."))
    elif st == 200:
        R.append(result(16, "404 page", "WARN", "Missing pages return status 200 (common for single-page apps). Make sure a 'Page not found' message with a Home button shows.",
                        "Show a Not Found view for unknown routes."))
    else:
        R.append(result(16, "404 page", "FAIL", "Missing pages show a bare error (status %s)." % st, "Add a custom 404 page with a link back home."))

    # 17/18 forms
    forms = [f for p, _, _ in pages.values() for f in p.forms]
    if not forms:
        R.append(result(17, "Form validation", "N/A", "No forms found." + (js_note if spa else "")))
        R.append(result(18, "Spam protection", "N/A", "No forms found."))
    else:
        weak = 0
        for f in forms:
            ins = [i for i in f["inputs"] if i.get("type", "text") not in ("hidden", "submit", "button")]
            if not any("required" in i for i in ins):
                weak += 1
            for i in ins:
                nm = (i.get("name", "") + i.get("id", "")).lower()
                if "email" in nm and i.get("type") != "email":
                    weak += 1
                if any(k in nm for k in ("phone", "mobile", "tel")) and i.get("type") != "tel":
                    weak += 1
        R.append(result(17, "Form validation", "PASS" if not weak else "WARN",
                        "%d form(s); %s" % (len(forms), "fields use required/type rules." if not weak else "%d weak spots (no required fields or wrong input types)." % weak),
                        "" if not weak else "Mark required fields, use type=email/tel, and show the error next to the field. Test: submit empty, wrong email, short number."))
        guarded = any(g in lower_all for g in SPAM_GUARDS)
        R.append(result(18, "Spam protection", "PASS" if guarded else "FAIL",
                        "Captcha/honeypot found." if guarded else "Forms have no captcha or honeypot.",
                        "" if guarded else "Add a hidden honeypot field or a free captcha (Cloudflare Turnstile)."))

    # 19 analytics
    an = [x for x in ANALYTICS if x in lower_all]
    R.append(result(19, "Analytics", "PASS" if an else "WARN", ("Found: " + ", ".join(an)) if an else "No analytics found: you won't know who visits.",
                    "" if an else "Add simple analytics (cookieless options exist, e.g. Cloudflare Web Analytics)."))

    # 20 call to action
    cta_words = ["order", "book", "buy", "contact", "message", "call", "sign up", "get started", "download",
                 "subscribe", "shop", "reserve", "inquire", "mag-order", "mag-book", "bumili", "i-message", "install", "try", "start"]
    cands = [t for _, t in home.anchors] + home.buttons
    ctas = sorted({t.strip()[:30] for t in cands if t and any(w in t.lower() for w in cta_words)})
    R.append(result(20, "Call to action", "PASS" if ctas else "WARN",
                    ("Buttons found: " + ", ".join(ctas[:6])) if ctas else "No clear action button found on the home page.",
                    "" if ctas else "Add one clear main button (Order / Book / Message us) above the fold."))

    order = {"FAIL": 0, "WARN": 1, "CHECK": 2, "PASS": 3, "N/A": 4}
    counts = {k: sum(1 for r in R if r["status"] == k) for k in order}
    print("# Website Launch Check: %s" % home_url)
    print("Scanned %d page(s) in %.0fs.  PASS %d | FAIL %d | WARN %d | CHECK %d | N/A %d\n" % (
        len(pages), time.time() - t0, counts["PASS"], counts["FAIL"], counts["WARN"], counts["CHECK"], counts["N/A"]))
    print("RESULT: %d of 20 passed. %d must be fixed before launch (FAIL). %d should be fixed (WARN). %d need a manual check (CHECK). %d do not apply (N/A).\n" % (
        counts["PASS"], counts["FAIL"], counts["WARN"], counts["CHECK"], counts["N/A"]))
    print("| # | Item | Result | Details | Fix |")
    print("|---|------|--------|---------|-----|")
    for r in R:
        print("| %d | %s | %s | %s | %s |" % (r["num"], r["item"], r["status"], r["detail"].replace("|", "/"), r["fix"].replace("|", "/")))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump({"url": home_url, "pages": list(pages), "results": R, "counts": counts}, f, indent=1)


if __name__ == "__main__":
    main()
