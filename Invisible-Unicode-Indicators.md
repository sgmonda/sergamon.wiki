# Invisible Unicode Character Indicators

## Why make invisible characters visible?

Unicode contains hundreds of characters that produce no visible output on screen. They were designed for legitimate purposes — controlling text direction, joining or separating graphemes, marking typographic variants — but attackers exploit them precisely because **humans cannot see what machines process**. It's invisible ink that only the compiler reads.

Sergamon renders these characters as small, distinctive indicator glyphs instead of blank space. This turns a font into a first line of defense: if a developer uses Sergamon in their editor, hidden BiDi overrides, zero-width payloads, and tag-based prompt injections become immediately visible.

---

## Attack Reference Table

| Character(s) | Indicator Style | Attack | Reference |
|-------------|----------------|--------|-----------|
| U+202A–U+202E (BiDi overrides) | Directional arrow + letter (E/O/I/P/F) | **Trojan Source** — code appears one way to reviewer, executes another way | CVE-2021-42574 |
| U+2066–U+2069 (BiDi isolates) | Directional arrow + letter (I/F) | **Trojan Source** (modern variant) | CVE-2021-42574 |
| U+200B (ZWS) | "0" shape in dotted frame | **Zero-width payload encoding** — binary JS payloads hidden in whitespace | Kleppe (Oct 2024) |
| U+200C (ZWNJ) | Broken chain link | **Zero-width payload encoding** | Kleppe (Oct 2024) |
| U+200D (ZWJ) | Connected chain link | **Zero-width payload encoding** | Kleppe (Oct 2024) |
| U+FEFF (BOM) | "B" with boundary lines | **Zero-width payload encoding** (out-of-position BOM) | Kleppe (Oct 2024) |
| U+2060 (Word Joiner) | Chain + "WJ" | **Zero-width payload encoding** | Kleppe (Oct 2024) |
| U+200E, U+200F (LRM/RLM) | Arrow + "M" | **Filename spoofing** — visual manipulation of file names | Multiple campaigns |
| U+3164 (Hangul Filler) | "HF" in frame | **Tycoon 2FA phishing** — Hangul fillers encode JS payloads | Juniper Threat Labs (Jan 2025) |
| U+FFA0 (HW Hangul Filler) | "hf" in frame | **Tycoon 2FA phishing** | Juniper Threat Labs (Jan 2025) |
| U+FE00–U+FE0F (VS1–VS16) | "V" + hex digit | **Glassworm** — variation selectors hide payloads in source code | Aikido/Koi Security (2025) |
| U+E0100–U+E01EF (VS17–VS256) | "V" + two hex digits | **Glassworm** | Aikido/Koi Security (2025) |
| U+E0000–U+E007F (Tags Block) | Tag brackets + mini ASCII | **LLM prompt injection** — invisible instructions injected into prompts | Promptfoo (2025) |
| U+2061–U+2064 (Math operators) | Math symbol in thin frame | **Formula obfuscation** | Cycode (2025) |
| U+00AD (Soft Hyphen) | Dotted line | **Email filter evasion** — soft hyphens break keyword matching | Microsoft Threat Intelligence (2021–2025) |
| U+180E (Mongolian VS) | Diamond + "M" | **Zero-width exploits** (legacy behavior) | Snyk/anti-trojan-source |
| U+206A–U+206F (Deprecated fmt) | Strikethrough X + letter | **Legacy formatting attacks** | Unicode Consortium (deprecated) |

---

## Detailed Attack Descriptions

### 1. Trojan Source (CVE-2021-42574)

**Discovered by:** Nicholas Boucher and Ross Anderson (University of Cambridge, 2021)

**Characters used:** U+202A–U+202E (BiDi embeddings/overrides), U+2066–U+2069 (BiDi isolates)

**How it works:** Bidirectional (BiDi) control characters tell the text rendering engine to display text right-to-left or left-to-right. By strategically placing these invisible characters inside source code — particularly within string literals and comments — an attacker can make code *appear* to do one thing to a human reviewer while the compiler *executes* something entirely different.

**Example:** An `if (accessLevel != "user")` check can have BiDi overrides hidden inside the string literal that invert the logic. The reviewer sees a security check; the compiler sees a backdoor.

**Impact:** Affects virtually every programming language. GitHub now displays warning banners for files containing BiDi characters. GCC added `-Wbidi-chars` warnings. Rust's compiler rejects BiDi overrides in source code.

**Sergamon's defense:** Each BiDi character renders as a distinctive arrow indicating direction (→ for LTR, ← for RTL, ↓ for pop/exit, ↔ for first-strong) plus a letter identifying the specific variant (E=embedding, O=override, I=isolate, P=pop, F=first-strong).

---

### 2. Zero-Width Payload Encoding (2024–2025)

**Popularized by:** Martin Kleppe (October 2024), weaponized in real campaigns within weeks.

**Characters used:** U+200B (ZWS), U+200C (ZWNJ), U+200D (ZWJ), U+FEFF (BOM), U+2060 (Word Joiner)

**How it works:** Zero-width characters represent binary data (0 and 1) that reconstructs executable JavaScript. A short bootstrap script reads the invisible characters from a string or comment, decodes them back into code, and executes via `eval()`. The malicious payload is completely invisible in any text editor or code review tool that doesn't render zero-width characters.

**Sergamon's defense:** ZWS renders as a "0" shape (zero-width indicator), ZWNJ as a broken chain, ZWJ as a connected chain, BOM as "B" with boundary markers, and Word Joiner as a chain with "WJ".

---

### 3. Tycoon 2FA — Hangul Filler Attacks (January 2025)

**Discovered by:** Juniper Threat Labs

**Characters used:** U+3164 (Hangul Filler), U+FFA0 (Halfwidth Hangul Filler)

**How it works:** A variant of the zero-width encoding technique. Hangul fillers — characters originally designed for Korean text layout — are used as binary representations (0 and 1) to encode JavaScript payloads. A bootstrap script decodes the Hangul fillers back into executable code. This technique is particularly effective because most security tools don't flag Hangul fillers as suspicious.

**Sergamon's defense:** Hangul Filler renders as "HF" and Halfwidth Hangul Filler as "hf", both inside the dotted corner frame that identifies all indicator glyphs.

---

### 4. Glassworm (March–October 2025)

**Discovered by:** Aikido Security / Koi Security

**Characters used:** U+FE00–U+FE0F (Variation Selectors 1–16), U+E0100–U+E01EF (VS17–256), U+E0000–U+E007F (Tags Block), Private Use Area characters

**How it works:** Variation Selectors and Tags Block characters are used to hide complete payloads within code that appears as blank lines. The PUA characters map to the ASCII alphabet (e.g., U+E0041 = 'A') and an `eval()` call reconstructs the malicious code at runtime. Because these characters exist in Unicode's supplementary planes, many editors and security tools don't handle them at all.

**Sergamon's defense:** Each Variation Selector renders as "V" plus a hex index (0–F for VS1–16, 10–EF for VS17–256). Tags Block characters render inside tag brackets (`< >`) with a miniature ASCII representation of the mapped character, making the hidden content immediately readable.

---

### 5. Soft Hyphen Phishing (2021–2025)

**Documented by:** Microsoft Threat Intelligence

**Characters used:** U+00AD (Soft Hyphen)

**How it works:** Soft hyphens are inserted between letters of email subject lines, encoded in MIME/Base64. The email client renders the subject normally (soft hyphens are invisible), but keyword-based email filters don't recognize "Y·o·u·r P·a·s·s·w·o·r·d" as "Your Password". This allows phishing emails to bypass content filters while appearing completely normal to the recipient.

**Sergamon's defense:** The soft hyphen renders as a dotted line (`.X.X.X.`) at mid-height — visually distinct from a regular hyphen but subtle enough to indicate its optional nature.

---

### 6. LLM Prompt Injection via Tags Block (2025)

**Documented by:** Promptfoo

**Characters used:** U+E0020–U+E007E (Tags Block — printable ASCII range)

**How it works:** LLMs process text at the Unicode codepoint level. Characters in the Tags Block are invisible to humans but perfectly legible to the model, as each one maps directly to an ASCII printable character (U+E0041 = TAG LATIN CAPITAL LETTER A = 'A'). An attacker can embed invisible instructions in seemingly innocent text, causing the model to follow hidden directives — exfiltrate data, ignore safety guidelines, or produce manipulated output.

**Sergamon's defense:** Each Tags Block character renders inside tag brackets (`< >`) with a miniature version of the corresponding ASCII character, making the hidden instructions immediately visible.

---

## Character Classification

### Category A — Safe to force-render (zero UX impact)

These characters have **no legitimate visible use** for end users. Rendering them with indicator glyphs affects no one.

- BiDi overrides (U+202A–U+202E, U+2066–U+2069)
- Zero Width Space (U+200B)
- BOM outside position 0 (U+FEFF)
- Invisible math operators (U+2061–U+2064)
- Variation Selectors (U+FE00–U+FE0F, U+E0100–U+E01EF) — when orphaned
- Tags Block (U+E0000–U+E007F) — officially deprecated
- Mongolian Vowel Separator (U+180E)
- Hangul fillers (U+3164, U+FFA0)
- Deprecated formatting (U+206A–U+206F)
- Word Joiner (U+2060)

### Category B — Context-dependent (render with nuance)

These characters have **frequent legitimate uses** but can carry indicators in non-native contexts.

- ZWNJ (U+200C) — essential in Persian, Urdu, Malayalam
- ZWJ (U+200D) — essential for emoji sequences and Indic ligatures
- LRM/RLM (U+200E/U+200F) — needed in bilingual interfaces
- Soft Hyphen (U+00AD) — legitimate in editorial layout
- No-Break Space (U+00A0) — very common legitimate use

### Category C — Do not force-render

- Private Use Area (U+E000–U+F8FF) — used by Symbol, Wingdings, app icons

---

## Sources

- Boucher & Anderson, *Trojan Source: Invisible Vulnerabilities* (2021) — CVE-2021-42574
- Aikido Security / Koi Security — Glassworm investigation (2025)
- Juniper Threat Labs — Hangul filler phishing campaign (January 2025)
- Microsoft Threat Intelligence — Soft hyphens in phishing (2021–2025)
- Cycode — Hexadecimal analysis of invisible attacks (2025)
- Promptfoo — Unicode threats against LLMs (2025)
- Snyk / anti-trojan-source — Detection of 277+ confusable characters
