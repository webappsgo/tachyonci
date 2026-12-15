# Translating TachyonCI

## Current status

TachyonCI currently embeds six locale JSON files: English (`en`), Arabic
(`ar`), German (`de`), Spanish (`es`), French (`fr`), and Italian (`it`). The
locale count in this guide and in the README must match the files in
`src/common/i18n/locales/`. Locale availability does not guarantee that every
feature is fully translated; report untranslated or incomplete user-facing
text as a product issue.

The shared package provides language normalization, translated-message lookup,
plural formatting, text direction, and locale metadata. The server resolves
language from an explicit `?lang=` selection, a `lang` cookie, the best
supported `Accept-Language` match, then the configured default language (`en`
by default). An unsupported `?lang=` uses English for that response. The
cookie is written only after the Preferences consent category is accepted.
Embedded locale documents are served at `/locales/{language}.json`. The
Preferences page offers the embedded locales when preference cookies are
accepted.

## Locale files

English (`en.json`) is the source catalog; translators never edit it. They
translate its values into a single locale file. Locale files use lowercase
language codes and identical nested keys. Preserve interpolation variables
exactly, including braces and names. Keep product names, protocol names, code,
paths, configuration keys, URLs, and literal values users enter untranslated.

Each locale has metadata for its code, English name, native name, text
direction, CLDR plural categories, catalog version, and optional translator
credits in `meta.translators`. The runtime embeds `locales/*.json` into each
binary that imports `src/common/i18n`; no locale file is read from the local
machine at runtime.

### Date, time, and number formats

Every locale supplies `format.date`, `format.time`, and `format.datetime` as
Go reference-time layouts, plus the applicable `format.am`, `format.pm`, and
`format.digits` values. Use the examples in `en.json` as the layout reference;
do not replace them with strftime directives. A signed-in user's or
administrator's `date_format` or `time_format` appearance preference replaces
that part of the locale layout unless the preference is `auto`. The application
formats user-facing dates and times through the shared locale formatter.
Request time zones resolve to UTC for Tor
requests, then a signed-in regular user's valid timezone preference, then the
server's `TZ` setting (default `America/New_York`). Administrators have no
timezone preference, and timezone selection never comes from
`Accept-Language`. API responses, logs, and audit records remain RFC 3339 UTC
for machine use.

To add or edit a locale:

1. Developers add or change message keys in `en.json` and keep every shipped
   locale in sync in the same change when they can write reliable translations.
   Translators never edit `en.json`; they update one existing locale file per
   contribution.
2. When adding a locale, also update its metadata, runtime registry,
   configuration, and the README/translation-guide language counts.
3. Keep locale structure and key order aligned with `en.json`; preserve every
   interpolation variable and all CLDR plural categories required by the
   language. Do not translate keys, code, routes, or configuration names.
4. Use a fluent, idiomatic translation when able. If a language is outside the
   contributor's fluency, leave it for a human translator and report that
   limitation instead of guessing. Languages do not wait for native-speaker
   review when a reliable translation is available.
5. Run `make test`; the locale tests validate embedded files, metadata,
   message-key parity, plural categories, and interpolation variables.
6. Review changed UI at 320, 768, and 1280 pixels. Check longer text for
   clipping and overflow, and check right-to-left pages in mirrored layouts.
   For scripts that system fonts may not cover, add an appropriate shared font
   stack and verify that long text without spaces wraps with
   `overflow-wrap: anywhere`.

## Glossary

| English term | Arabic (ar) | German (de) | Spanish (es) | French (fr) | Italian (it) |
|--------------|-------------|-------------|--------------|-------------|--------------|
| Token (authentication credential) | رمز | Token | token | jeton | token |
| Build (pipeline execution) | عملية بناء | Build | compilación | compilation | compilazione |
| Node (registered machine) | عقدة | Knoten | nodo | nœud | nodo |
| Paste (submit text) | لصق | einfügen | pegar | coller | incollare |
| Rotate (replace credential) | تدوير | rotieren | rotar | renouveler | ruotare |
| Revoke (invalidate credential) | إلغاء | widerrufen | revocar | révoquer | revocare |
| Preferences (browser settings) | التفضيلات | Einstellungen | preferencias | préférences | preferenze |

## Review and credit

Translator credits follow the locale metadata. The current locale files contain
no translator credits; this table stays one row per locale and is updated when
a contributor opts in to being credited.

| Locale | Language | Translators |
|--------|----------|-------------|
| `ar` | Arabic | — |
| `de` | German | — |
| `en` | English | — |
| `es` | Spanish | — |
| `fr` | French | — |
| `it` | Italian | — |

Use a consistent formal register and complete phrases; never assemble a
sentence from translated fragments. Keep recurring terms consistent with the
glossary. Respect each language's punctuation and quotation rules, including
French nonbreaking spaces before `: ; ! ?`. Locale-aware number and currency
formatting comes from the application's CLDR-backed formatter, not hand-built
translation strings.

Machine translation is expected when the writer can produce a reliable,
natural result. Human translators may correct any locale through the normal
contribution flow; accepted corrections remain authoritative during later
syncs. A contributor may add their chosen name or handle to that locale's
`meta.translators`. After the contribution is merged, the maintainer updates
credits here and keeps the README language count synchronized. Native-speaker
review is welcome but is not a merge gate.

Keep product and brand names, protocol and technology names, code, file names,
configuration and API keys, URLs, and literal values users enter (such as
`dark` and `auto`) untranslated. The machine-readable `llms.txt` headings,
instructions, route-registry summaries, and OpenAPI `operationId` values stay
English; resolved branding inside that document may follow the request
language. The last-resort error page is fixed English because it runs when the
template or translation machinery has failed. The license-mandated DB-IP
attribution text also stays exact. The service worker's first-use offline
fallback is English only until a page stores translated offline strings; it is
then replaced by localized strings. Do not translate these fixed strings
unless AI.md changes that contract.
