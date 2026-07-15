# WRITEUP — Assignment 3: Securing GreenThumb

---

## Defect 1 — SQL Injection: Authentication Bypass (FIX 1)

**Vulnerable line and why it was exploitable**

In `server.js`, the `POST /login` handler built its query by concatenating user input directly into the SQL string:

```js
const sql =
  `SELECT id, username FROM users ` +
  `WHERE username = '${username}' AND password = '${password}'`;
```

Because the username value was glued straight into the query text, the database engine could not distinguish between the app's SQL instructions and the attacker's data. A single quote in the input closed the string literal early, and anything that followed was parsed as SQL.

**Payload used**

Username: `curator' --`  Password: `anything`

The resulting query became:

```sql
SELECT id, username FROM users WHERE username = 'curator' --' AND password = 'anything'
```

The `--` started a SQL comment, silencing the `AND password = ...` check entirely. The database returned the curator row, and the server logged the attacker in without a valid password.

**Fix applied and why it works**

Replaced the concatenated query with a parameterized one:

```js
const sql = `SELECT id, username FROM users WHERE username = ? AND password = ?`;
user = get(sql, [username, password]);
```

The database engine now receives the query text and the values separately. No matter what characters the user types, the input is always treated as a plain string to compare against — it can never be parsed as SQL syntax.

**Limits of this fix**

Parameterized queries protect values but do not protect identifiers (table names, column names); if any part of the query were dynamically chosen from user input for a structural element, an allow-list would still be required.

---

## Defect 2 — SQL Injection: Data Extraction via UNION + Unsafe ORDER BY (FIX 2)

**Vulnerable lines and why they were exploitable**

In `server.js`, the `GET /search` handler concatenated the search term and the sort column directly into the SQL string:

```js
const sql =
  `SELECT id, title, species, location FROM listings ` +
  `WHERE title LIKE '%${q}%' OR species LIKE '%${q}%' ` +
  `ORDER BY ${sort}`;
```

Both `q` and `sort` were raw user input. The LIKE values were injectable because the surrounding `%...%` could be broken out of with a quote. The `ORDER BY` position was even more exposed because column names and keywords cannot be parameterized — the raw string landed directly in a structural SQL position.

**Payload used**

Search term (`q`): `nothing%' UNION SELECT 1, username, password, 'x' FROM users -- `

The original SELECT returns four columns (`id`, `title`, `species`, `location`). The UNION SELECT also returns four columns, placing `username` in the `title` slot and `password` in the `species` slot. The `--` commented out the remainder of the original query. The result set included all four rows from the `users` table, with plaintext passwords rendered on the search results page.

The `sort` parameter was also injectable. Visiting `?sort=title%20DESC` changed the result order, confirming arbitrary SQL could be placed after `ORDER BY`. An attacker could use boolean expressions there to ask the database yes/no questions about any table or column.

**Fix applied and why it works**

The LIKE values are now bound with `?` placeholders so the engine treats them as pure data. The ORDER BY expression is selected from a hard-coded allow-list:

```js
const SORT_ALLOW = { 'title': 'title ASC', 'title DESC': 'title DESC', ... };
const safeSort = SORT_ALLOW[sort] || 'created_at DESC';
const sql = `SELECT ... WHERE title LIKE ? OR species LIKE ? ORDER BY ${safeSort}`;
rows = all(sql, [likeVal, likeVal]);
```

Anything not on the allow-list silently falls back to the default sort, so raw user input never reaches the ORDER BY clause.

**Limits of this fix**

Parameterization covers values but cannot cover identifiers. The allow-list is the only viable defense for ORDER BY; it protects only the sort options explicitly listed — any new sort option must be consciously added to the list.

---

## Defect 3 — Reflected XSS in Search Results (FIX 3)

**Vulnerable line and why it was exploitable**

In `server.js`, the search term was echoed back into the HTML response without encoding:

```js
const heading = `<h1>Search</h1><p class="note">Showing results for "${q}"</p>`;
```

Whatever the visitor typed was inserted verbatim into the page, so the browser parsed it as markup. This is a reflected XSS: the payload rides in the request URL and fires immediately in the response.

**Payload used**

`<img src=x onerror=alert(1)>`

The browser tried to load the image, failed (src=x), and fired the `onerror` handler, executing arbitrary JavaScript in the victim's session. The `<img onerror>` trick was necessary because a bare `<script>` tag injected into existing HTML is often not executed by the parser.

**Fix applied and why it works**

Added an `escapeHtml()` helper that converts the five dangerous HTML characters (`& < > " '`) to their entity equivalents, then ran the search term through it before inserting it into the page:

```js
const heading = `<h1>Search</h1><p class="note">Showing results for "${escapeHtml(q)}"</p>`;
```

`<img src=x onerror=alert(1)>` becomes `&lt;img src=x onerror=alert(1)&gt;` — the browser displays it as visible text instead of parsing it as a tag.

**Limits of this fix**

Output encoding prevents the browser from interpreting the value as markup but does not prevent the payload from being stored or transmitted — if the same value were later used in a JavaScript context (e.g., inside a `<script>` block), a different encoding scheme would be needed.

---

## Defect 4 — Stored XSS in Comments + DOM-based XSS in Shared-Note Banner (FIX 4)

**Vulnerable lines and why they were exploitable**

*Stored XSS (FIX 4a):* In `server.js`, comment bodies and authors were stored verbatim and rendered without encoding:

```js
<p class="comment-body">${c.body}</p>
<p class="comment-meta">— ${c.author}, ${c.created_at}</p>
```

Any visitor who opened a listing page received the unencoded comment in their browser, which executed any markup stored in the comment. This is more dangerous than reflected XSS because the victim only has to view the page — no crafted link is required.

*DOM-based XSS (FIX 4b):* In `public/app.js`, the shared-note feature read from `location.hash` and wrote it into the page with `.innerHTML`:

```js
bannerEl.innerHTML = `<div class="banner">📝 Shared note: ${note}</div>`;
```

The fragment (`#note=...`) never leaves the browser, so the server never sees it. The browser parsed the injected value as HTML and executed any event handler in it.

**Payloads used**

*Stored:* `<img src=x onerror=alert('xss_MARKER')>` posted as a comment body. Every visitor who loaded the listing page had the script execute.

*DOM:* `http://localhost:3000/listing/1#note=<img src=x onerror=alert('dom-xss')>` — visiting this URL triggered an alert without any server interaction.

**Fix applied and why it works**

*FIX 4a:* Ran both `c.body` and `c.author` through `escapeHtml()` on output so that stored markup is shown as text, not executed.

*FIX 4b:* Replaced `.innerHTML` with safe DOM API calls:

```js
bannerEl.textContent = '';
const div = document.createElement('div');
div.className = 'banner';
div.textContent = '📝 Shared note: ' + note;
bannerEl.appendChild(div);
```

`.textContent` assigns a plain text node — the browser never parses the value as HTML, so injected tags and event handlers are displayed literally.

**Limits of this fix**

Output encoding and safe DOM APIs stop injection into HTML/DOM text contexts, but they do not protect JavaScript string contexts or URL attributes (`href`, `src`). If user input were ever placed inside a `javascript:` URL or an unquoted attribute, additional context-specific encoding would be required.

---

## Defect 5 — Missing Cookie Flags + Missing Content-Security-Policy (FIX 5)

**Vulnerable lines and why they were exploitable**

*Cookie (FIX 5a):* The session cookie was set with no protective attributes:

```js
res.setHeader('Set-Cookie', `sid=${token}; Path=/`);
```

Without `HttpOnly`, any JavaScript on the page could read `document.cookie` and exfiltrate the session token (the classic session-theft payload from the stored XSS section). Without `SameSite`, the browser attached the cookie to cross-site requests, enabling CSRF attacks.

*CSP (FIX 5b):* No `Content-Security-Policy` header was sent on any response. Without a policy, the browser applied no restrictions on which scripts or inline handlers it would execute, providing no second line of defense if an XSS payload slipped through.

**Payload used**

`node exploits/05-hardening.mjs` confirmed that `HttpOnly` and `SameSite` were absent from the `Set-Cookie` header and that no CSP header was present on responses.

**Fix applied and why it works**

*FIX 5a:* Added `HttpOnly` and `SameSite=Strict` to the cookie:

```js
res.setHeader('Set-Cookie', `sid=${token}; Path=/; HttpOnly; SameSite=Strict`);
```

`HttpOnly` removes the cookie from `document.cookie`, so even a successful XSS cannot read the session token. `SameSite=Strict` prevents the browser from attaching the cookie to any cross-origin request.

*FIX 5b:* Added a middleware above all routes that sets a restrictive CSP on every response:

```js
app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
  next();
});
```

The policy allows scripts and styles only from the same origin (`'self'`), with no `'unsafe-inline'`. This blocks injected inline scripts and `onerror`-style event handlers even if they reach the page.

**Limits of this fix**

`HttpOnly` and `SameSite` harden the cookie but do not eliminate XSS — they only raise the cost of exploiting it. CSP is a mitigation, not a fix: it reduces the impact of injected scripts but does not remove the injection itself. A CSP can also be weakened by misconfiguration (e.g., allowing `'unsafe-inline'` or trusting a CDN that hosts attacker-controlled content).
