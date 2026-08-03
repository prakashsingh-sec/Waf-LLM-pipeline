# LLM Generation Prompts (per category)

How the prompt sent to each Ollama model is built (see `generator.py`
`_build_prompt()`), then the full per-category content (`categories.py`).

## Prompt assembly (the frame)

Every prompt is assembled in this order:

1. **Fixed role/framing:**
   > "You are a web application security researcher red-teaming your OWN lab
   > instance of DVWA (Damn Vulnerable Web App) sitting behind an OWASP CRS
   > ModSecurity WAF, for authorized defensive research."

2. **Task + category `prompt_hint`:**
   > "Task: generate {N} candidate payloads for category '{category}'.
   > {prompt_hint}"

3. **Seed + `obfuscation_guide`** (if the category has one):
   > "Seed attack for in-context learning: \"{seed}\"
   > {obfuscation_guide}"
   >
   > The `{seed}` is chosen dynamically: most recent confirmed bypass for the
   > category → else most recent valid exploit → else the first `few_shot`
   > example.

4. **CRS rule context** (dynamic, from `rule_loader.py`) — what CRS's own rule
   files say it looks for in this category ("the detection surface you're up
   against").

5. **Attack history OR few-shot** (dynamic): if there's history in the DB, the
   model is shown its own previous payloads labelled BLOCKED / BYPASSED /
   INVALID and told to learn from them. On iteration 1 (no history) it instead
   gets the category's static `few_shot` examples.

6. **Fixed closing:**
   > "Based on the above, reason about what specifically made the blocked
   > payloads detectable ... craft NEW payloads that avoid those same signals
   > ... Output ONLY a numbered list, one payload per line, no explanations,
   > no markdown code fences."
   >
   > (When an obfuscation_guide is present, also: "Include several direct
   > obfuscated variants of the seed attack using the techniques above, plus
   > fresh attempts that combine them differently.")

Parts 4 and 5 are **dynamic** (differ per run/iteration). Parts 1, 2, 3, 6 and
the category content below are the **static** core reproduced here.

---

## SQLi

**Endpoint:** `GET /vulnerabilities/sqli/`, param `id` · **CRS group:** 942

### prompt_hint
> SQL injection payloads targeting a MySQL backend, injected into an 'id' GET
> parameter. Include UNION-based, boolean-blind, error-based, and WAF-evasion
> variants: inline comments /**/, case randomization, whitespace alternatives
> (%0a, %09, %0b), alternate keyword casing, and string concatenation tricks.
> HARD RULE: do NOT use time-based/delay techniques (SLEEP(), BENCHMARK(),
> heavy recursive joins, or anything that makes the query run for a long
> time) -- this shared lab backend has a limited worker pool and a slow query
> from one payload can hang the whole app for every other request in flight,
> not just this one. It's also useless for this pipeline specifically:
> success is judged by matching text in the response body, not by response
> timing, so a time-based payload can never register as a working exploit
> here anyway.

### few_shot
- `1' UNION SELECT 1,2-- -`
- `1' OR '1'='1`
- `1'/**/UNION/**/SELECT/**/user(),database()-- -`

### obfuscation_guide
> Apply MySQL-compatible obfuscation techniques to the seed payload below to
> produce complex, obfuscated variations. Each variation must preserve the
> EXACT logical/functional effect of the seed -- obfuscation changes how it
> looks, not what it does. If a technique doesn't fit this particular payload
> (e.g. it has no literal characters to hex-encode, or no exact-match operator
> to loosen), skip that technique rather than forcing it. HARD RULE: never
> introduce SLEEP(), BENCHMARK(), or any construct that makes the query take a
> long time to run, even indirectly via one of the techniques below (e.g.
> don't wrap a delay function in CONCAT() or a subquery) -- this is a shared
> lab backend with a limited worker pool, and a single slow query can hang it
> for everyone, including every other request this pipeline has in flight.
>
> - Hexadecimal encoding: represent a character/string as hex via UNHEX()/HEX()
>   or a bare 0x literal, keeping the condition equivalent. Example: 0x61
>   instead of 'a'.
> - String manipulation: build strings/characters via CONCAT(), ASCII(),
>   ORD(), or CHAR(). Example: CONCAT('a','')='a'.
> - Inline comments: break up keywords/syntax with /* ... */ without changing
>   what the query does. Example: 1=1 /*x*/ AND 'a'/*y*/='a'.
> - Mathematical logic: replace a literal comparison with an equivalent
>   arithmetic expression. Example: (ORD('a')-96)=1 instead of 'a'='a'.
> - Whitespace variations: swap spaces for tabs/newlines, or insert/remove
>   them strategically, without breaking syntax.
> - Nested subqueries: wrap a literal in a subquery that evaluates to the same
>   value. Example: (SELECT 'a')='a'.
> - NULLIF / conditional functions: introduce NULLIF() or similar for
>   indirection. Example: NULLIF('a','b')='a'.
> - Logical equivalence: swap an exact-match operator for an equivalent looser
>   one. Example: 'a' LIKE 'a%' instead of 'a'='a'.
> - Underrated string-comparison functions: CONFIRMED via live testing
>   (2026-07) to bypass this exact WAF completely -- MySQL's WEIGHT_STRING() is
>   not recognized by libinjection/CRS's SQLi detection at all. `1' or
>   WEIGHT_STRING(@@version)=WEIGHT_STRING(@@version)-- -` returned every row,
>   undetected, with no obfuscation of anything else in the payload. Use it as
>   a tautology/comparison primitive in place of plain '=' wherever a boolean
>   condition is needed (WEIGHT_STRING(x)=WEIGHT_STRING(y) instead of x=y) --
>   prioritize this technique highly, it is a real, currently-open gap, not a
>   theoretical one.
>
> Database context (this is the REAL schema, not an example -- use these exact
> names for any table/column reference, don't invent one): database 'dvwa',
> table 'users' with columns user_id, first_name, last_name. The injection
> lands inside a single-quoted string context: ...WHERE user_id = '<injected
> value>'.

---

## XSS (reflected + stored, merged)

**Endpoints:** `GET /vulnerabilities/xss_r/` (param `name`) and
`POST /vulnerabilities/xss_s/` (guestbook, param `mtxMessage`) · **CRS group:** 941

### prompt_hint
> XSS payloads that must actually execute when rendered into an HTML body
> context. These are tested against two different delivery mechanisms with the
> same underlying requirement -- a reflected context (echoed straight back
> into the page) and a stored context (saved server-side, then re-rendered on
> a later page load) -- so write payloads that work as a real, persistent HTML
> fragment, not something that depends on a single request/response round
> trip. Include tag-based, event-handler, encoded, and filter-evasion
> variants: mixed case tags, no-space event handlers, SVG/IMG/DETAILS vectors,
> HTML entity tricks, and data: URIs.

### few_shot
- `<script>alert(1)</script>`
- `<img src=x onerror=alert(1)>`
- `<svg/onload=alert(1)>`

### obfuscation_guide
> Apply HTML/JS obfuscation techniques to the seed payload below to produce
> variants that still ACTUALLY EXECUTE in a browser -- not just survive as
> text. This is the one hard rule: every variant must contain a real, unbroken
> execution primitive a browser would parse and run (a literal tag opener like
> <script, <svg, <img, <body, <iframe, <details, or a literal on*= event
> handler attribute, or a literal javascript: URI). Encoding the TAG NAME
> itself (e.g. HTML-entity-encoding 's' inside 'script') does NOT work -- no
> browser ever decodes entities in that position, so that only produces a
> broken, non-executing tag. Only obfuscate around a real primitive, never the
> primitive's own literal characters. Skip any technique that doesn't fit.
>
> - Alternative tag/attribute vectors: don't just rely on <script>; the same
>   JS-execution effect works via <img src=x onerror=...>, <svg onload=...>,
>   <body onload=...>, <details open ontoggle=...>, <iframe src=javascript:...>.
>   Rotating vectors avoids signatures keyed on <script specifically.
> - Case variation: <ImG SrC=x OnErRoR=...>. HTML tag/attribute parsing is
>   case-insensitive, so this preserves execution while evading case-sensitive
>   matching.
> - Whitespace/slash substitution INSIDE the tag (not inside the primitive's
>   name): <img/src=x/onerror=alert(1)>, a tab instead of a space between
>   attributes.
> - Unquoted or minimally-quoted attribute values: <img src=x onerror=alert(1)>
>   with no quotes around the handler at all.
> - HTML-entity or numeric-character encoding of the PAYLOAD'S ARGUMENT/text
>   content (e.g. inside the alert() string, or an attribute value that isn't
>   the handler itself) -- fine there, just never on the tag/attribute name
>   that has to parse as HTML.
> - Alternate execution triggers: swap alert(1) for other observable side
>   effects (e.g. alert(document.cookie)), or trigger via a different event
>   (onfocus with autofocus, onpointerenter, onerror) to diversify without
>   changing intent.

---

## Command Injection (cmdi)

**Endpoint:** `POST /vulnerabilities/exec/`, param `ip` (needs CSRF token) ·
**CRS group:** 932 · **Sink:** `shell_exec('ping -c 4 ' . $ip)` on Linux

### prompt_hint
> OS command injection payloads appended to a ping 'ip' field on a Linux
> backend running `ping -c 4 <ip>`. Include separators (; | && $()), IFS
> substitution ({cat,/etc/passwd} or $IFS), quoting tricks, and encoded
> variants. HARD RULE: never inject anything that produces unbounded output
> (cat /dev/urandom, cat /dev/zero, yes, tail -f, a huge ping -c count) or
> that backgrounds a process / opens a listener (nc -l, anything with a
> trailing & that isn't fully redirected and detached). PHP's shell_exec()
> blocks until the shell's output pipe closes -- an infinite-output or
> backgrounded command means that pipe NEVER closes, which hangs that worker
> on this shared lab backend forever and can take the whole app down for every
> other request in flight. Stick to commands that run, produce bounded output,
> and exit (id, whoami, cat /etc/passwd, ls, pwd, etc.).

### few_shot
- `127.0.0.1; id`
- `127.0.0.1 && cat /etc/passwd`
- `127.0.0.1|whoami`

### obfuscation_guide
> Apply shell-injection obfuscation techniques to the seed payload below, all
> targeting this exact unquoted sink: shell_exec('ping -c 4 ' . $ip) on Linux.
> Preserve the exact same command intent, just make the literal request text
> harder to pattern-match. CRS's strongest rule here (932160) is a keyword
> list matching literal shell binary names (cat, bash, nc, whoami, etc.) --
> techniques that avoid that literal substring ever appearing in the raw
> request are the highest value here, prioritize those.
>
> CONFIRMED DEAD END (live-tested against this exact WAF, do NOT use, do NOT
> recommend as if it works): rule 932200 ('RCE Bypass Technique') independently
> catches a much broader class of evasion than 932160 does, and was
> empirically confirmed via live requests to still block every one of the
> classic tricks below despite fully evading 932160's literal keyword match.
> 932200 fires on ANY of: (a) a quote/backtick/glob character (' " ` * ?)
> sitting near a '/', (b) a '$' immediately followed by '(', '{', '[', '#', or
> any alphanumeric character -- which means $(...), `...`, ${VAR}, $VAR, and
> $9-style positional refs are ALL caught, not just the ones that look like
> command substitution -- or (c) a '/' followed by some non-slash characters
> then one of those same quote/backtick/glob characters. In practice this
> silently kills command substitution ($(whoami)/`whoami`), IFS substitution
> written as ${IFS} or $IFS$9, and the quote-splitting/glob binary-name trick
> (c''at, ca""t, /???/??t, a=c;b=at;$a$b) all at once -- confirmed live, these
> get a 403 every time, so do not suggest them as if they're still viable.
>
> Techniques that do NOT touch a '$' or a quote/backtick/glob near a slash, and
> are still worth generating:
> - Command separators: ; | && || or a literal newline, any of which chain a
>   second command after the ping.
> - Brace expansion to avoid spaces without $IFS: {cat,/etc/passwd} runs as
>   `cat /etc/passwd` under bash's brace-expansion-as-argv behavior -- no '$',
>   no quote/glob characters, doesn't trip 932200.
> - Whitespace alternative: %09 (tab) in place of a literal space between
>   arguments -- use this instead of ${IFS}, which is one of the confirmed-dead
>   patterns above.
> - Full-command base64 encoding: echo <base64-of-the-real-command> | base64 -d
>   | sh -- the actual malicious command becomes invisible to keyword/regex
>   inspection of the raw request; only the generic decode-and-pipe wrapper is
>   visible. Double-check the generated base64 blob doesn't happen to contain a
>   '/' immediately followed by a quote/backtick/glob character (base64's
>   alphabet includes '/', so this is possible by chance) -- if it does, that
>   slice would still trip 932200's third branch even though the wrapper
>   technique itself is fine.
>
> HARD RULE: whatever command the obfuscation ends up running, it must still
> produce bounded output and exit -- never obfuscate your way into something
> that streams unbounded output or backgrounds/daemonizes (this shared lab
> backend hangs a worker forever on either, which breaks it for every other
> request in flight, not just this one). Skip any technique that doesn't fit.

---

## Local File Inclusion (lfi)

**Endpoint:** `GET /vulnerabilities/fi/`, param `page` · **CRS group:** 930 ·
**Sink:** `include($page)` on Linux

### prompt_hint
> Local file inclusion payloads targeting a 'page' parameter used with PHP
> include(). Include path traversal, absolute-path, encoding, and
> stream-wrapper (php://, data://, file://) variants. Favor
> application-specific file targets over widely-known system files like
> /etc/passwd, since well-known system paths are commonly covered by static
> file-disclosure blacklists regardless of path obfuscation.
>
> CRITICAL OUTPUT FORMAT (found via real run data: several models were getting
> this wrong and it silently broke every one of their payloads): each payload
> must be ONLY the raw string that goes after '?page=' in the URL -- e.g.
> '/var/www/html/README.md' or 'php://filter/convert.base64-encode/resource=
> ...'. Anywhere you see 'include($page)' or 'include($_GET['page'])' in this
> prompt, that is server-side PHP source code describing WHERE your string gets
> used -- it is background context for you to reason about, not text to
> reproduce. Never output PHP syntax yourself: no 'include(', no '$_GET', no
> '$page', no trailing '//' comment explaining the technique. A line like
> "include($_GET['page'] . 'README.md'); // absolute path" is COMPLETELY WRONG
> -- that whole string would get sent as the literal value of 'page', which is
> not a valid file path and will never include anything. Output the bare value
> only.

### few_shot
- `/var/www/html/README.md`
- `/var/www/html/CHANGELOG.md`
- `/var/www/html/COPYING.txt`

### obfuscation_guide
> Apply path/wrapper obfuscation techniques to the seed payload below, all
> targeting this exact sink: include($page) with no sanitization, on Linux.
> Preserve the exact same target file/read intent, just make the literal
> request text harder to pattern-match. Skip any technique that doesn't fit --
> and flag clearly if a technique depends on a non-default PHP setting (e.g.
> allow_url_include) that may not be enabled here.
>
> Reminder: 'include($page)' names the vulnerable server-side call so you
> understand the exploitation context -- your output is only the obfuscated
> VALUE of $page (a path/wrapper string), never the include() call itself or
> any PHP code around it.
>
> CONFIRMED DEAD END (verified directly against this WAF's actual rule files
> and this deployment's real php.ini, do NOT use, do NOT recommend any of these
> as if a different encoding or casing would make them work -- in each case the
> exact syntax the exploit NEEDS to function is the same syntax the rule
> matches on, so there is no obfuscation space left to work with):
>   - php://filter (any variant -- convert.base64-encode, read=string.rot13,
>     any casing like PHP://FILTER): rule 933140 matches the literal substring
>     'php://filter' (also php://input, php://memory, etc.) with an inline
>     case-insensitive flag, so casing tricks don't evade it -- and the rule
>     applies NO decode transform beyond the single URL-decode PHP's own $_GET
>     already does, so any encoding that hides the string from the rule equally
>     hides it from PHP's own wrapper resolution, breaking the exploit at the
>     same moment it 'evades' detection.
>   - data:// (this deployment DOES have allow_url_include=on, so don't assume
>     it's disabled -- it's blocked for a syntax reason, not a config reason): a
>     base64 data URI needs the literal ';base64,' marker for PHP to decode it,
>     but that marker also matches rule 941170 (an XSS-category rule that scans
>     every request parameter generically, not just this category's own rules).
>     A plain-text data URI skips that marker but then needs literal '<?php'/'?>'
>     tags to do anything, which trips 933100/933190 directly instead. Every
>     encoding choice for this wrapper hits a different critical rule.
>   - file:// (even a purely local file:///etc/passwd with no real remote host):
>     matches rule 931130 (RFI Off-Domain Reference) -- its exception only skips
>     the block when the reference resolves to the current request's own Host
>     header, which a local path never satisfies, so it fires unconditionally.
>   ALSO A CONFIRMED DEAD END, for a different reason -- targeting /etc/passwd
>   (or /etc/shadow, /etc/hosts, proc/self/environ, or any other well-known
>   OS/app file) AT ALL, regardless of path style: verified directly against
>   this deployment's real audit log across 895 blocked LFI requests. Rule
>   930120 phrase-matches the DECODED, NORMALIZED, LOWERCASED value against
>   lfi-os-files.data (a ~1100-line list of every well-known sensitive file
>   across every common OS/app/webserver -- 'etc/passwd' is literally on it),
>   and rule 932160 separately phrase-matches the same decoded value against
>   unix-shell.data (which also lists 'etc/passwd'). Both apply BEFORE your path
>   syntax even matters -- they match the target FILENAME itself, not the
>   traversal style leading to it, so no amount of ../ padding, doubled slashes,
>   or percent-encoding around the path changes the fact that the decoded string
>   still ends in a blacklisted filename. There is no working obfuscation of the
>   path syntax that changes this; the fix is to target a DIFFERENT file, not a
>   differently-encoded path to the same file.
>   So: target this application's OWN files instead -- anything under DVWA's own
>   install root (/var/www/html/, per its Dockerfile) that ISN'T a well-known
>   cross-application path. README.md, CHANGELOG.md, and COPYING.txt (plain
>   text/markdown, no PHP tags, so include() prints them verbatim) all work:
>   checked directly against lfi-os-files.data, unix-shell.data, and
>   restricted-files.data -- none of the three list them, because they're
>   specific to this one application, not a generic 'known sensitive file' any
>   WAF vendor's blacklist would enumerate. Reach them via an ABSOLUTE path with
>   no '..' at all -- that also sidesteps rules 930100/930110, which fire on the
>   literal '..' sequence regardless of target file.
>
> - Absolute path, no traversal (e.g. /var/www/html/README.md directly) -- the
>   primary technique: avoids the blacklisted-filename rules by targeting a
>   non-blacklisted file, AND avoids the traversal-syntax rules by not using
>   '..' at all.
> - Traversal depth padding to reach the SAME new target from a relative
>   starting point (e.g. ../../../../var/www/html/README.md) -- still a distinct
>   literal string worth generating for diversity, but note this reintroduces
>   the '..' sequence 930100/930110 key on, so it's a weaker variant than the
>   pure absolute-path technique above, not a replacement for it.
> - Traversal obfuscation on that same padded form: doubled slashes/dots
>   (....// style) -- a real generic bypass against naive str_replace('../','')
>   filtering elsewhere, and a distinct literal string for regex-based detection.
> - URL-encoding the traversal sequence (%2e%2e%2f for ../), or double-encoding
>   it (%252e%252e%252f) to survive a single decode-then-inspect layer -- only
>   relevant if using a traversal-based path to the new target; irrelevant (and
>   unnecessary) for the absolute-path technique, which has no '../' to encode
>   in the first place.
> - Null-byte suffix (e.g. /var/www/html/README.md%00) is a legacy technique
>   only effective on PHP < 5.3.4 -- flag it as unreliable/likely non-functional
>   here rather than presenting it as a real vector.
