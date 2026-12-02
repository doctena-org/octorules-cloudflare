# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.18.2] - 2026-12-02

### Added
- Python 3.15 support.

### Removed
- Python 3.10 support (end of life). Python 3.11 or later is required.

### Fixed
- **CF100** no longer flags rate limiting rules that share an expression but differ in their `ratelimit` settings, such as the steps of an escalating ban.
- **CF101** no longer reports the rules after an always-true rate limiting rule as unreachable; a rate limit acts only above its threshold.

## [0.18.1] - 2026-10-20

### Fixed
- **CF228** no longer says Cloudflare rejects every other shape; `(A) and cf.zone.plan eq "ENT"` is accepted too.

## [0.18.0] - 2026-10-20

### Added
- **CF228** (ERROR): an account-level `waf_custom_rules`, `waf_managed_rules` or `rate_limiting_rules` filter that is neither the ENT clause alone nor one parenthesised group followed by `and` and the ENT clause. Cloudflare rejects such a filter, failing the whole phase; `not (A) and (cf.zone.plan eq "ENT")` is one.
- **CF229** (ERROR): a WAF attack-score field (`cf.waf.score`, `cf.waf.score.*`) in an account-level `waf_custom_rules` or `rate_limiting_rules` rule, which the entry point rejects.
- **CF310** (ERROR): `bitwise_and` (`&`) in an HTTP phase expression or `counting_expression`, which the Rulesets API rejects.

### Changed
- Minimum `octorules-wirefilter` dependency: `>=0.7.0`.
- `coalesce`, `hash_in_range`, `trim`, `trim_start` and `trim_end` are recognised, with Cloudflare's argument rules; **CF306** also covers a literal source in the `trim` functions.
- **CF223** and **CF227** also recognise `cf.zone.plan == "ENT"` as marking an account-scoped rule.
- A comparison with a field or function call on its right-hand side (`http.request.uri.path ne raw.http.request.uri.path`) no longer raises **CF001**; fields on either side are linted.

## [0.17.2] - 2026-09-25

### Changed
- Minimum `octorules-wirefilter` dependency: `>=0.6.0`.

### Fixed
- Runs no longer fail intermittently with `PydanticUserError` ("BaseModel
  cannot be instantiated directly"). The provider sets
  `DEFER_PYDANTIC_BUILD=false` unless already set, so the SDK builds its
  models at import instead of racing to build them in worker threads.
- `set_config` accepts `webmcp_enabled` and `webmcp_packs`, added in
  cloudflare 5.8.0 and previously flagged as unknown parameters (**CF203**).

## [0.17.1] - 2026-09-06

### Fixed
- Ruleset writes no longer fail after the change has reached Cloudflare.
  cloudflare 5.7.0 returns a plain `dict` from ruleset write responses, which
  raised `AttributeError` once the PUT had landed.
- `set_cache_settings` accepts `origin_range_requests`, added in cloudflare
  5.7.0 and previously rejected as an unknown parameter.

## [0.17.0] - 2026-09-03

### Fixed
- `dump` no longer emits `bot_management.using_latest_model`, a read-only
  field whose presence made a dumped zone file fail its own lint.
- **CF200** accepted: `execute` in `http_ddos_rules`, which is how the DDoS
  managed ruleset is deployed with overrides. It previously errored on a
  working configuration.

### Added
- **`security_txt`**, managing the zone's RFC 9116 `/.well-known/security.txt`
  file. `contact` and `expires` are required while `enabled` is true; lint
  warns once `expires` has passed.
- **`managed_transforms`**, toggling Cloudflare's managed request/response
  header transforms. The plan fails when a declared toggle would leave both
  sides of a conflict the live API declares enabled.
- **`cloud_connector_rules`**, managing the zone's Cloud Connector routing
  rules as an ordered list identified by `description` (the API persists no
  `ref`). Six new lint rules (CF490-CF495) plus full expression analysis and
  request-phase field checks on rule expressions.
- **`alerting_policies`**, managing the account's notification policies from
  the account rules file: identity by `name`, `$name` webhook references,
  zone names in `filters.zones`, and validation against the account's
  `available_alerts` registry.
- **`ciphers`** in `zone_tls`: the zone's TLS 1.2 cipher allowlist.
  Order-insensitive; `[]` resets to Cloudflare's default list while an omitted
  key leaves the zone's list unmanaged. Lint warns on CBC/static-RSA suites
  and unknown names, and errors on IANA-style names and TLS 1.3-only lists.

## [0.16.0] - 2026-08-16

### Added
- **`zone_tls`**, a new section mirroring Cloudflare's SSL/TLS tab: `ssl`,
  `min_tls_version`, `tls_1_3`, `zero_rtt`, `always_use_https`,
  `automatic_https_rewrites` and `security_header` (HSTS). A block naming only
  some fields leaves the rest as they are.
- Lint rejects HSTS settings that cannot work — `preload` without
  `include_subdomains`, with a `max_age` under a year, or with
  `always_use_https: "off"` — and warns on `ssl: flexible`/`off` and a
  `min_tls_version` of `1.0`/`1.1`.

### Changed
- Minimum `octorules` dependency: `>=0.35.0` (for `iter_audit_rules`).

### Fixed
- Content scanning deleted expressions before creating them, so one failing
  delete left the zone stripped of expressions and with none of the new ones.
  Creates now run first.
- `zone_security`, `leaked_credentials` and `content_scanning` stopped at the
  first failed API call, applying an unreported subset. Every change is now
  attempted and the error names what applied and what did not.

## [0.15.0] - 2026-08-10

### Changed
- Development status classifier: Beta → Production/Stable.
- **CF401** is now an ERROR: the API requires `ratelimit.characteristics`
  (the old WARNING claimed a missing list "applies globally" — it is
  rejected instead).
- **CF400** also fires when `ratelimit.period` is missing or not an integer
  (previously only an invalid integer was caught).

### Fixed
- `audit` no longer counts a value compared with `ne`/`!=` as a match
  target; the comparison exempts it, like `not (... in ...)`.
- CF513, CF524, CF525, CF532, CF533 and CF536 now match the symbolic
  comparison operators (`<`, `<=`, `>`, `>=`) in expressions, not only the
  word spellings.

## [0.14.0] - 2026-08-08

### Added
- **CF226**: `skip` action parameter that does not exist in its phase — ERROR
  where the API rejects it at sync time, WARNING where it may only be silently
  ignored.
- **CF227** (ERROR): a stored list (`$name`) referenced from an account-scoped
  `waf_custom_rules` rule. The account entry point rejects it as an unrecognised
  sub-expression; move the condition into the custom ruleset it executes.

### Changed
- Minimum `octorules` dependency: `>=0.33.0`; minimum
  `octorules-wirefilter`: `>=0.5.2`.
- **CF010** reports a removed phase name at ERROR and recognises the nested
  spelling.
- The catalog severity of CF210/CF211/CF213 is ERROR, matching what the
  findings already reported.

### Removed
- **CF403**: it warned on Cloudflare's ordinary count-briefly-block-longer
  rate-limit shape.

### Fixed
- `audit` no longer counts a negated match (`not (ip.src in ...)`) as a match
  target, which made `ip-overlap` and `zone-drift` compare exemptions as blocks.

## [0.13.0] - 2026-07-26

### Added
- Zone files can nest all Cloudflare sections under a single `cloudflare:` block;
  the flat spelling is deprecated.
- Cache rules support `set_cache_settings.vary` (custom Vary headers, Cloudflare
  SDK 5.6+), validated by **CF415** (ERROR) across `default`, `headers`,
  `action`, `languages` and `media_types`.

### Removed
- The `waf_managed_exceptions` phase alias. **Rename to
  `waf_managed_rules` before upgrading** — a stale section is skipped
  with only a log warning, silently unmanaging its rules. Lint flags
  the old name as an error (CF010), and core's `strict_sections: true`
  turns the skip into a hard error.
- The empty `[wirefilter]` extra (wirefilter is a base dependency since
  0.12.0).
- Lint rule **CF009** (unknown top-level key) — superseded by octorules
  `CORE011`, which covers every provider and raises an error.
- `PageShieldFormatter.format_report` — core removed the dead
  `FormatExtension.format_report` drift-report hook.

### Changed
- Minimum `octorules` dependency: `>=0.32.0` (settings extensions and
  Page Shield use its public API; no output changes).
- Minimum Cloudflare SDK: `cloudflare>=5.6,<6.0` — the linter schema tracks the
  SDK's `action_parameters` models.

## [0.12.2] - 2026-07-02

### Fixed
- `plan` no longer shows a spurious `logging: enabled: true` MODIFY on
  every non-`skip` rule (Cloudflare stores rule-level `logging` only on
  skip rules).

## [0.12.1] - 2026-07-02

### Changed
- Requires octorules >= 0.30.0. Cloudflare-specific behavior moved here
  from core: the `SUPPORTS_PAGE_SHIELD` constant, the
  `logging: {enabled: true}` rule default, and the custom-ruleset
  required-field declarations. Plans, diffs, and applies are unchanged.
- Malformed list-API responses now raise `ProviderError` instead of
  silently truncating pagination.

## [0.12.0] - 2026-07-01

### Added
- Magic Transit / Layer-4 phases are now linted: packet-field expressions
  (`ip.proto`, `tcp.*`, `udp.*`) validate against the wirefilter Layer-4 scheme
  instead of raising spurious unknown-field and parse errors.

### Changed
- `octorules-wirefilter` is now a required dependency (previously the optional
  `[wirefilter]` extra). The bundled `schemas.json` field snapshot is removed —
  the field and function registry is always built from wirefilter at import.
  `pip install octorules-cloudflare` now installs wirefilter; the `[wirefilter]`
  extra is kept as a no-op for compatibility.

## [0.11.1] - 2026-06-20

### Fixed
- Rules using SDK-aliased `action_parameters` keys — notably
  `set_cache_settings` with `status_code_ttl` — no longer show a perpetual
  no-op `MODIFY` in `plan`/`sync`.

## [0.11.0] - 2026-06-19

### Changed
- Require Cloudflare SDK 5.x (`cloudflare>=5.4,<6.0`); support for SDK 4.x is
  dropped. The linter schema is synced to the 5.x `action_parameters` models,
  registering new `set_cache_settings` parameters (`shared_dictionary`,
  `strip_etags`, `strip_last_modified`, `strip_set_cookie`), `set_config`
  parameters (`content_converter`, `disable_pay_per_crawl`,
  `redirects_for_ai_training`, `request_body_buffering`,
  `response_body_buffering`), `skip` parameter (`phase`), and `serve_error`
  parameter (`asset_name`).

## [0.10.0] - 2026-06-18

### Added
- **CF225** (ERROR): a rate-limiting rule cannot use both `ip.src` and
  `cf.unique_visitor_id` characteristics — Cloudflare documents them as
  mutually exclusive (IP vs IP with NAT support) and rejects rules that
  set both.
- **CF409** (ERROR): on Free/Pro/Business plans a rate-limiting rule
  using a challenge action (`managed_challenge`, `js_challenge`,
  `challenge`) must set `mitigation_timeout` to 0 — those tiers cannot
  pair a challenge with a duration. Only fires when the plan tier is
  Free, Pro, or Business.
- **CF479** (ERROR): a redirect list's `source_url` (matching URL) must
  not contain a query string. Cloudflare rejects such Bulk Redirects at
  deploy time with API error 10053; query matching is controlled by
  `preserve_query_string`. Catches at lint time what previously only
  surfaced on the post-merge deploy.
- **CF447** (ERROR): a request-header transform cannot modify headers
  Cloudflare reserves — `cf-*`/`x-cf-*` (only `cf-connecting-ip` may be
  removed), `cookie` (removable, not settable), and the visitor-IP
  headers `x-forwarded-for` / `true-client-ip` / `x-real-ip` /
  `x-forwarded-proto` (removable, not settable).
- **CF448** (ERROR): a transform header name may contain only letters,
  digits, hyphen, and underscore (`^[A-Za-z0-9_-]+$`), for request and
  response header rules.
- **CF480** (ERROR): a list name must match `^[a-z0-9_]+$` and be at
  most 50 characters, per Cloudflare's list naming rules. Previously
  only a missing/duplicate name was checked.

### Fixed
- The linter no longer crashes on a non-string header name in a
  transform rule (e.g. a numeric YAML key); it now reports CF440.

## [0.9.0] - 2026-06-11

### Added
- Post-apply read-back for the settings extensions: values Cloudflare
  accepts but does not store now warn at sync time instead of
  resurfacing as a diff on every plan.

### Changed
- **CF420** rejects the graduated security levels (`low`, `medium`,
  `high`) in Configuration Rules; Cloudflare only accepts them
  zone-wide.
- **CF501** now enforces the documented Enterprise quotas (300 rules
  per phase, 1,000 WAF custom rules) and covers rate limiting rules
  on every plan tier.

### Removed
- **CF017**: superseded by **CF224**, which enforces the same 4,096
  character cap on the normalized expression the API actually
  receives. `# octorules:disable=CF017` suppressions are now inert.

### Fixed
- Settings fields not exposed on a zone (plan/product gated) are now
  skipped and reported as plan notes instead of planning an
  un-closable Modify on every run.
- The read-only `using_latest_model` field is no longer diffed.

## [0.8.9] - 2026-06-02

### Fixed
- Page Shield policy **updates** no longer send the raw multi-line YAML CSP
  value, which Cloudflare rejected with `HTTP 400` "unknown directive". The
  update path now normalizes the `value` to its canonical single-line form
  (matching the create path and the plan comparison). This was surfaced by
  the 0.8.8 silent-skip fix, which made Page Shield updates actually execute
  for the first time — exposing that the update path, unlike create, sent the
  un-normalized value.

## [0.8.8] - 2026-06-02

### Added
- **CF224** (action, ERROR): rule expression exceeds Cloudflare's
  4096-character API cap. Cloudflare rejects longer expressions at
  deploy with API error 20127 ("expression size N exceeded maximum
  4096"); `octorules plan` cannot see it, so the failure only shows
  up on the post-merge sync. CF224 catches it at lint time. The
  length is measured on the normalized (single-line) form the API
  receives, so multi-line YAML block scalars are judged by their
  collapsed length. Move large inline value lists into a stored list
  and reference it (e.g. `ip.src in $my_list`).

### Fixed
- Page Shield policy **updates and deletes** are no longer silently
  skipped. `get_all_page_shield_policies` stripped each policy's `id`
  before the planner saw it, so every existing policy was planned with
  no id and dropped at apply time — `octorules plan` showed the change
  but `sync` applied nothing (no error). The `id` is now preserved for
  the planner and still stripped from `dump` output. Only creates were
  unaffected.

## [0.8.7] - 2026-05-20

### Added
- **CF223** (action, ERROR): `action: skip` in account-scoped
  `waf_custom_rules` rules. Cloudflare rejects this combo at deploy
  with API error 20016 ("skip is not valid in kind=root rulesets
  with phase http_request_firewall_custom"). Account scope is
  detected by the documented `cf.zone.plan eq "ENT"` expression
  suffix. Move the rule to a zone-level YAML, or rewrite the
  action as `block` / `managed_challenge`.

## [0.8.6] - 2026-05-18

### Fixed
- Rate-limit lint checks (CF400-CF408, CF213) no longer false-fire
  on well-formed rate-limit rules. They now read from the rule's
  `ratelimit:` block instead of `action_parameters`.

## [0.8.3] - 2026-05-13

### Added
- **CF105** (cross-rule, ERROR): two or more rules in the same phase with
  `action: execute` targeting the same managed-ruleset `id`. Cloudflare's
  API rejects this with error 20014; the rule catches the violation at
  lint time before `sync` fails.

## [0.8.2] - 2026-05-13

### Fixed
- Per-rule `logging.enabled` is now preserved across `dump` and `sync`.
  Previously it was stripped from YAML and omitted from the PUT body,
  so Cloudflare's PUT-default of `true` silently overwrote rules that
  were `false` — turning quiet skip rules into per-match `firewall_event`
  emitters. After upgrading, the next `dump` will materialise `logging:`
  on every rule; review the diff and correct values that should be `false`.

### Changed
- Requires `octorules>=0.27.0` (for the matching planner default behaviour).

## [0.8.1] - 2026-05-04

### Added
- **CF550** (value, WARNING): percent-encoded literal value (`%2F`, `%20`) on decoded URI field with a literal-comparison operator — never matches; use the decoded form or the `raw.*` field variant.

## [0.8.0] - 2026-05-04

### Added
- **CF027** (structure, INFO): expression has leading/trailing whitespace.
- **CF516** (style, INFO): mixed English (`and`/`eq`) and C-like (`&&`/`==`)
  operators in the same expression.
- **CF517** (style, INFO): mixed `and`/`or` without explicit parentheses —
  wirefilter binds `and` tighter, surprising readers.
- **CF518** (style, INFO): inline list `in {…}` exceeds 25 entries; suggest
  extracting to a stored list.
- **CF546** (value, WARNING): suspicious regex pattern, dispatched by field
  type — unescaped `.` on hostname/URI/path/cert-DN fields, unescaped `?` on
  URI fields (with an `https?` exception), and `/*/` or trailing `/*` on
  path fields. Uses `regex_field_pairs` from wirefilter 0.4.0; no-ops when
  wirefilter is unavailable. See `docs/lint/stage2-per-rule.md` for the
  full sub-check breakdown.
- **CF547** (value, WARNING): empty inline list `field in {}` always
  evaluates to false (CF016 only caught the literal `false` form).
- **CF548** (value, WARNING): regex pattern matches every value
  (`matches "."`, `".*"`, `""`); path-aware, so `"/"` and `"/.*"` also fire
  on path fields.
- **CF549** (value, INFO): fully-anchored literal regex (`^foo$`) that
  simplifies to `eq`. Conservative — only alphanumerics plus `_`, `-`, `/`,
  and escaped dots/slashes.

### Changed
- Repinned `octorules-wirefilter` to `>=0.4.0,<1.0` for the 9 new fields,
  2 new JWT functions, and `regex_field_pairs` output.
- `overlay.toml`: added Enterprise-tier markers for the 2 new
  `cf.llm.prompt.*` fields; removed 3 entries for the deleted
  `http.request.jwt.claims.exp.sec` family.
- `schemas.json` regenerated from wirefilter 0.4.0.

## [0.7.12] - 2026-04-29

### Fixed
- `CloudflareProvider.zone_plans` now returns a snapshot copy of the
  internal mapping. Callers can no longer mutate the provider's
  cached zone-plan state by accident (matches the contract already
  used by the Google and Bunny providers).
- `_list_items` (used by `octorules` for IP/redirect/ASN lists) now
  caps pagination at 1000 pages. A malformed cursor chain from the
  API can no longer hang the caller indefinitely; `ProviderError` is
  raised instead.

## [0.7.10] - 2026-04-18

### Fixed
- Thread-safety on first concurrent initialization of six extension
  modules — Page Shield, Bot Management, Content Scanning, Zone
  Security, Leaked Credentials, and URL Normalization. Previously
  these used a flag-only registration pattern without a lock, leaving
  a narrow race on the very first concurrent call where multiple
  threads could enter the body simultaneously.

### Changed
- Minimum ``octorules`` dependency: ``>=0.26.0`` (was ``>=0.24.0``).

## [0.7.9] - 2026-04-14

### Changed
- Extension dump and prefetch functions now log informative messages instead
  of silently swallowing errors: `log.info` for insufficient permissions,
  `log.debug` for products not enabled on the zone.

## [0.7.8] - 2026-04-13

### Fixed
- CF478 (IP overlap detection in lists): Replace O(n²) brute-force with
  sweep-line algorithm (O(n log n)). Fixes severe performance regression on
  large IP lists (e.g. 10,000-item Ahrefs list caused 26s+ lint time;
  now < 1s).

## [0.7.7] - 2026-04-13

### Added
- CF446: Header `remove` operation should not include `value` or `expression`
  (WARNING).
- CF477: IP address has host bits set in IP list (WARNING).
- CF478: Overlapping IP/CIDR entries in IP list (WARNING).

### Changed
- CF210, CF211, CF213, CF410, CF442: Valid options moved to `suggestion` field
  for better SARIF/IDE integration.
- Explicit `RULE_IDS` per validator module (matches CF pattern for dead-rule
  detection).

## [0.7.6] - 2026-04-10

### Fixed
- `create_custom_ruleset` now passes the `description` parameter to the Cloudflare API (was silently dropped).
- `_cf_prepare_rule` raises a clear `ValueError` with rule ref and phase context when a rule is missing the required `expression` field (was a bare `KeyError`).

### Changed
- Linter rule registration is now thread-safe (`threading.Lock`).

### Removed
- Unused `format_plan` and `count_changes` methods from `BotManagementFormatter` and `UrlNormalizationFormatter`.

## [0.7.5] - 2026-04-09

### Added
- CF408 lint rule — validates `score_per_period` range (1–10,000,000),
  matching the existing CF407 check for `requests_per_period`.
- Bulk operation polling now enforces a maximum of 30 poll attempts
  in addition to the existing timeout, preventing indefinite retries on
  persistently malformed API responses.
- Pre-commit hook now runs `yamllint` on workflow files.

### Fixed
- Regex fallback operator detection no longer produces false positives
  when short operator names (`eq`, `ne`, `le`, etc.) appear as substrings
  of field names or string literals (e.g. `"eq"` inside `"request"`).
  Now uses word-boundary matching for all alphabetic operators.
- CF410 now rejects non-string `mode` values in TTL parameters
  (`edge_ttl`, `browser_ttl`).  Previously, `mode: 123` or `mode: true`
  silently passed validation.

## [0.7.4] - 2026-04-08

### Changed
- Credential error now includes env var hint matching Azure/Google/Bunny pattern

### Fixed
- Test import updated for removed `validate` subcommand in core

## [0.7.3] - 2026-04-07

### Added
- `version` and `disable_railgun` registered as API-only `action_parameters`
  fields — stripped during dump and plan normalization so they no longer appear
  in YAML or trigger CF203 warnings.
- Regression test: linter action schemas are cross-checked against the
  Cloudflare SDK models. If the SDK adds a new field, the test fails until it
  is explicitly added to the schema or registered as an API field to strip.

## [0.7.2] - 2026-04-07

### Added
- CF220 lint rule — validates `sensitivity_level` values in execute overrides
- CF221 lint rule — validates `content_type` values in serve_error responses
- CF222 lint rule — validates `ruleset` value in skip actions must be `"current"`
- `crawler_protection` enum validation and `auto_update_model` boolean
  type-check in bot management extension

### Changed
- `timeout` parameter default harmonised: signature now uses `None` (was
  `30.0`), body applies `30.0` when `None`. Matches all other providers.

## [0.7.1] - 2026-04-06

### Added
- `raw_response_fields` and `transformed_request_fields` added to valid `log_custom_field` action parameters
- `score`, `ddos_dynamic`, `force_connection_close` action types with phase mappings
- `bypass_by_default` browser TTL mode (replaces incorrect `bypass`)
- `webp` polish value, `default` compression algorithm
- `additional_cacheable_ports` and `read_timeout` cache settings keys
- `remove_query_args` in transform function suppression

### Fixed
- Browser TTL mode `bypass` corrected to `bypass_by_default` per SDK
- `score` action `increment` parameter is optional (was incorrectly required)

### Removed
- Stale `disable_railgun`, `h2_prioritization`, `cache_deception_armor` from set_config parameters
- `version` from execute action parameters (it's a rule-level field, not action parameter)

## [0.7.0] - 2026-04-05

### Added
- `cloudflare_bot_management` extension — manage Bot Fight Mode settings
  (`fight_mode`, `enable_js`, `ai_bots_protection`, `suppress_session_score`)
  that the `bot_fight_rules` phase depends on.
- `cloudflare_url_normalization` extension — manage URL normalization settings
  (`scope`, `type`) that affect `http.request.uri.path` in all WAF rules.
- `cloudflare_zone_security` extension — manage WAF-relevant zone security
  defaults (`security_level`, `challenge_passage`, `browser_integrity_check`).
- `cloudflare_leaked_credential_check` extension — manage Leaked Credential
  Check feature toggle and detection rules (`cf.waf.credential_check.*`
  fields).
- `cloudflare_content_scanning` extension — manage Content Scanning (WAF
  anti-malware) feature toggle and custom scan expressions
  (`cf.waf.content_scan.*` fields).
- `docs/permissions.md` — comprehensive API token permissions reference mapping
  each phase and extension to its Cloudflare dashboard permission.

### Fixed
- `poll_bulk_operation` now validates status field type — rejects non-string or
  empty status values instead of silently accepting them.
- `_apply_page_shield` sent only changed fields on update —
  `update_page_shield_policy` requires all fields; now stores full
  `desired_policy` and sends all kwargs.
- `diff_page_shield_policies` silently dropped duplicate-description policies —
  added `log.warning` when `current_by_desc` overwrites.
- Cross-rule lint checks (CF102, CF103, CF104) skipped rules inside
  `custom_rulesets` entries — added `_iter_all_rules()` helper that recurses
  into custom ruleset rules.
- `_extract_function_call_args` failed on nested parentheses and parentheses
  inside string literals — replaced regex with depth-tracking parser that skips
  quoted strings.
- `"rewrite"` incorrectly listed as a terminating action — removed from
  `_TERMINATING_ACTIONS`, eliminating false CF101 warnings on stacked rewrite
  rules.
- `normalize_csp_value` failed on trailing semicolons and double semicolons —
  split on `";"` instead of `"; "` with empty-part filtering.

### Changed
- `normalize_csp_value` now uses simple whitespace collapsing instead of
  wirefilter's `normalize_expression`, which mangled CSP directives.
- `_PLAN_TIERS` dict extracted from `phase_linter.py` and `ast_linter.py` into
  shared `_constants.py`.
- `_cf_prepare_rule` now copies the input dict instead of mutating it in place.
- `register_cloudflare_audit` now has a `_registered` idempotence guard matching
  other registration functions.

## [0.6.2] - 2026-04-03

### Changed
- List page retry uses shared `retry_with_backoff()` from core with jitter.
- Parallel fetching uses shared `fetch_parallel()` from core (removed local
  implementation).
- Bulk operation polling adds random jitter to backoff intervals.
- `page_shield_policy_plans` kwarg removed from `ZonePlan()` calls — uses
  `extension_plans={"page_shield": [...]}` directly.
- List items pagination cursor extraction now type-checks `result_info` and
  `cursors` before access, preventing `AttributeError` on malformed API
  responses.

### Added
- End-to-end linter pipeline tests exercising all 4 passes.

### Removed
- `from __future__ import annotations` from all source files.

## [0.6.1] - 2026-04-02

### Fixed
- ``schemas.json`` regenerated with octorules-wirefilter 0.3.5 (v0.6.0
  shipped with a stale snapshot generated by wirefilter 0.3.3).

### Changed
- Pre-commit hook now runs ``pip install -e ".[dev,wirefilter]"`` before
  checks to ensure dependencies are current.

## [0.6.0] - 2026-04-02

### Added
- CF026: Custom ruleset rule count limit 1,000 per ruleset (WARNING).
- CF218: Execute overrides structure validation (ERROR).
- CF219: Skip action empty ruleset ID (WARNING).
- CF406: Rate limit characteristics per plan tier limit (ERROR).
- CF407: ``requests_per_period`` range validation 1–10,000,000 (ERROR).
- CF414: Cache TTL upper bound 31,536,000 seconds / 1 year (WARNING).
- CF432: Redirect ``target_url`` format validation (WARNING).
- CF451: Origin weight outside valid range 0.0–1.0 (ERROR).
- CF452: Origin route missing required fields (ERROR).
- CF476: List item count limit 10,000 per list (WARNING).

### Changed
- Expression parser cache is now bounded to 2,048 entries to prevent unbounded
  memory growth in long-running processes.
- `PageShieldFormatter.format_text()` migrated from raw ANSI codes to the
  `octorules._color.Pen` API (requires octorules ≥ 0.21.2).
- Pre-commit hook now runs `ruff check` and `ruff format --check` before the
  conditional schema regeneration, and uses `.venv/bin/python` instead of bare
  `python`.
- Removed CI `concurrency` blocks from lint and test workflows.

### Fixed
- CF401/CF402 no longer fire on ``execute`` action rules in
  ``rate_limiting_rules`` phase (ruleset references don't have rate limit
  parameters — thresholds live in the child rules).
- CF526 heuristic removed — it falsely flagged user-agent strings and other
  hyphenated values as header names.  Header name checks now only apply to
  bracket-accessed header maps (``http.request.headers["name"]``).

## [0.5.1] - 2026-03-31

### Changed
- CF203 (`unknown action_parameters key`) severity corrected from ERROR to WARNING, matching its rule definition.
- `ExpressionInfo` is now a frozen dataclass for cache safety.
- `parse_expression()` results are cached per expression, eliminating redundant wirefilter FFI calls across linter passes.
- `_load_overlay()` is now cached with `lru_cache`, avoiding repeated disk reads of `overlay.toml`.
- `sync_schemas.py` reuses `merge_wirefilter_overlay()` from the registry module instead of duplicating schema merge logic.

### Fixed
- CF421 now fires when `ssl` is a non-string type (e.g., YAML `off` parsed as boolean `False`).

### Added
- Tests for `create_custom_ruleset` and `delete_custom_ruleset` (account/zone scope, error wrapping).

### Removed
- Dead `py.typed` marker file.
- Empty `linter/rules/` directory.

## [0.5.0] - 2026-03-30

### Changed
- `_to_dict()` now raises `ProviderError` on conversion failure instead of
  silently returning an empty dict. Removed lenient/strict split
  (`_ruleset_to_dict` / `_rule_to_dict` helpers deleted).
- Page Shield apply replaced local sequential `_apply_parallel()` stub with
  the shared core `_apply_parallel()` import.
- API field filtering uses shared `strip_api_fields()` from core instead of
  inline `get_api_fields()` + dict comprehension.

### Fixed
- Bulk operation polling logs status at DEBUG level for diagnosability.

## [0.4.2] - 2026-03-30

### Fixed
- `_fetch_parallel()`: catch `concurrent.futures.TimeoutError` explicitly
  instead of `builtins.TimeoutError`, which did not match on Python 3.10.

### Changed
- `_normalize_plan_name()` now logs a warning when encountering an
  unrecognized Cloudflare plan name instead of silently returning the
  lowercased value.

## [0.4.1] - 2026-03-30

### Changed
- `_fetch_parallel()`: add `_PARALLEL_FETCH_TIMEOUT` (300 s) to
  `future.result()` to prevent indefinite hangs; `TimeoutError` is now
  caught and treated as a transient failure.
- Page Shield prefetch timeout extracted to `_PREFETCH_TIMEOUT` constant.
- Document `ThreadPoolExecutor` lifecycle in `_prefetch_page_shield`.
- `get_list_items()`: `JSONDecodeError` is now retried (may be caused by
  truncated HTTP responses) alongside `APIError` / `APIConnectionError`.
- `get_list_items()`: retry backoff now uses the shared `_POLL_BACKOFF`
  schedule instead of a linear `(attempt + 1) * 1.0` calculation.

### Added
- Ruff `B` (bugbear) and `RUF` lint rule categories to `pyproject.toml`.
- Per-file ruff ignores for test files (intentional unicode, regex patterns).
- Tests for `JSONDecodeError` retry-then-succeed path.

## [0.4.0] - 2026-03-25

### Added
- Audit IP extractor: extracts IP literals from wirefilter expressions and
  `$list_name` references for use by `octorules audit`.
- Export `CF_PHASE_NAMES` frozenset from package root.

## [0.3.1] - 2026-03-24

### Changed
- Default `timeout` from `None` to `30.0` seconds in `CloudflareProvider`.
  Prevents silent hangs if the Cloudflare API becomes unresponsive.
  Pass `timeout=None` explicitly to restore the previous behavior (SDK default).
- Extract `_LIST_ITEMS_PER_PAGE` and `_POLL_BACKOFF` module-level constants
  from inline magic numbers in `provider.py`.
- Add `timeout=120` to `future.result()` in Page Shield prefetch to prevent
  indefinite hangs during plan operations.

### Added
- `TestFetchParallelConcurrency` tests: partial failure, auth error
  propagation, worker capping, and mixed success under real concurrency.
- `TestErrorMapping` tests: verify each Cloudflare SDK exception type maps
  to the correct octorules exception, with message and chain preservation.
- `TestGetListItemsRetryExhaustion` tests: all retries fail, partial page
  success, zero-retries mode, and retry warning logging.

## [0.3.0] - 2026-03-23

### Added
- `create_custom_ruleset` and `delete_custom_ruleset` provider methods.
  Required by the updated `BaseProvider` protocol for custom ruleset
  lifecycle management. Cloudflare implementation calls the rulesets API
  directly (`rulesets.create` / `rulesets.delete`).

### Changed
- Requires `octorules>=0.18.0`.
- Consolidated `_ruleset_to_dict` and `_rule_to_dict` into shared `_to_dict`
  helper with strict/lenient modes.
- Moved `get_api_fields("list_item")` call outside pagination loop in
  `get_list_items` for better performance.

## [0.2.0] - 2026-03-19

### Added
- **Lint result locations.** YAML source locations (e.g. `doctena.com.yaml:106`)
  now appear in lint output for all CF rules.
- **Page Shield support** (`octorules_cloudflare.page_shield`). All Page Shield
  planning, applying, formatting, validation, and dumping code extracted from
  octorules core. Registered via the new extension hook system at import time.
  - `PageShieldPolicyPlan` dataclass
  - `diff_page_shield_policies()` — full diff using description as identity key
  - `validate_page_shield_policy()` — offline validation
  - `format_csp_value()` — readable multi-line YAML formatting for CSP values
  - `normalize_csp_value()` — **CSP source sorting** so reordering sources
    in YAML does not trigger an upstream change (source order is not
    significant in CSP)
  - `_apply_page_shield()` — create/update/delete via CF API
  - `_plan_page_shield()` — plan zone hook
  - `_dump_page_shield()` — dump hook with API field stripping
  - `PageShieldFormatter` — text/JSON/markdown/HTML/report formatting

### Changed
- Error wrapping uses `make_error_wrapper` and `format_api_error` from
  `octorules.provider.utils` instead of hand-rolled implementations.
- Requires `octorules>=0.17.0`.

## [0.1.0] - 2026-03-17

### Added

- Initial release: CloudflareProvider extracted from octorules core.
- Document `octorules:` rule-level metadata support (`ignored`, `included`,
  `excluded`) — inherited from octorules core.
- **Lint rule IDs use CF prefix.** All 127 rule IDs use provider-prefixed IDs
  (CF001–CF545) for consistency with AWS (WA*) and Google (GA*) providers.
- Entry point `octorules.providers: cloudflare` for auto-discovery by octorules core.
- Exception wrapping: CF SDK exceptions mapped to provider-agnostic base types.
- **`_cf_prepare_rule` hook.** Registered on all 23 Cloudflare phases via
  `Phase.prepare_rule`. Handles expression normalization, `enabled` defaulting,
  `counting_expression` normalization, and default action injection. This logic
  was previously in the octorules core planner.
- **Multi-provider linter scoping.** CF linter (yaml_validator, action_validator,
  etc.) only checks Cloudflare phases — ignores AWS/Google phases when multiple
  providers are installed.
- `CF_PHASE_NAMES`: exported frozenset of all 23 Cloudflare phase names.
- Linter plugin registers Cloudflare-specific API fields to strip
  (`register_api_fields()`) for rules, list items, and Page Shield policies.
- Linter plugin registers phase alias `waf_managed_exceptions` →
  `waf_managed_rules` via `register_phase_alias()`.
- Linter plugin registers non-phase keys (`custom_rulesets`, `lists`,
  `page_shield_policies`) via `register_non_phase_key()`.
- Schema docs (`docs/schemas.md`) and code-generation scripts
  (`scripts/sync_schemas.py`, `scripts/generate_fields.py`) moved from
  octorules core.

### Changed

- `CloudflareProvider.__init__` now uses keyword-only arguments (octodns-style
  kwargs passthrough). `token` is required; unknown kwargs are accepted and
  ignored.
- Provider method signatures use `provider_id` / `provider_ids` instead of
  `cf_phase` / `cf_phases` to match the octorules 0.16.0 `BaseProvider`
  protocol.
