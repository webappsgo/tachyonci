# Translating TachyonCI

## Current status

TachyonCI embeds English, Arabic, German, Spanish, French, and Italian locale JSON
files in `src/common/i18n/locales/`. The shared package provides language
normalization, translated-message lookup, plural formatting, text direction,
and locale metadata. The server selects a language from `?lang=`, the accepted
`lang` preference cookie, then `Accept-Language`, and serves embedded locale
documents at `/locales/{language}.json`. The Preferences page offers the
embedded locales when preference cookies are accepted.

Localization is still partial. Most server-rendered pages, CLI and agent
messages, API responses, email content, and JavaScript do not yet use the
translation catalog. Locale key parity currently checks that the six JSON
files match one another; it does not verify that every user-facing string in
the application has a catalog key. Do not treat a listed locale as complete
application-wide translation coverage.

## Locale files

English (`en.json`) is the source catalog. Locale files use lowercase language
codes and identical nested keys. Preserve interpolation variables exactly,
including braces and names. Keep product names, protocol names, code, paths,
configuration keys, URLs, and literal values users enter untranslated.

Each locale has metadata for its code, English name, native name, text
direction, plural categories, and catalog version. Use the CLDR plural
categories for that language. The runtime embeds `locales/*.json` into every
binary that imports `src/common/i18n`; no locale file is read from the local machine at
runtime.

To add or edit a locale:

1. Update `en.json` first when adding a message key.
2. Keep every locale's keys and order aligned with `en.json`; preserve
   interpolation variables and all required plural categories.
3. Translate every supported locale when the AI assistant can produce a
   reliable, idiomatic translation. If it cannot, leave that language for a
   human translator and report the limitation; do not ship a guessed
   translation or add a completion marker.
4. When adding a language, update the locale metadata and runtime registry.
5. Run `make test`; `TestLocalesFS` and `TestKeyConsistency` validate embedded
   locales, metadata, message keys, and interpolation variables.
6. Review changed UI at 320, 768, and 1280 pixels. Check that longer text does
   not clip or overflow and that right-to-left pages are mirrored correctly.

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

Use a consistent formal register, preserve placeholders and product terms, and
reuse the glossary above for recurring words. A human translation or correction
should change one locale file per contribution; adding a new language also
requires its registry/configuration changes. Contributors may add their name or
handle to that locale's `meta.translators`. After the contribution is merged,
the maintainer updates the credits here and in the README. Human review is
welcome at any time; accepted corrections remain authoritative in later locale
syncs.
