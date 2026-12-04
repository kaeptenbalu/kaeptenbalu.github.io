---
title: "MISP feed"
description: "Ingest the Telegram threat-intelligence feed into MISP: setup, object template and tags."
date: 2026-11-12
build:
  list: never
---

The data of the [Telegram Threat-Intelligence Feed](/api/) is also available as a **MISP feed**: one MISP event per Telegram bot, updated daily. Access uses **the same personal API key** as the REST API.

> **TLP:AMBER+STRICT** applies unchanged — keep the events inside your own organization (see [step 4](#4-add-the-feed)).

## What you get

| Element | Content |
|---|---|
| **Event** | One per Telegram bot (`Telegram bot <bot_id> (@username) used by malware for exfiltration`), dated to the earliest sample. |
| **Event report „Overview“** | Human-readable summary: tokens and their liveness, channels (token + chat) with sample counts and time span, malware families, infrastructure. |
| **`telegram-bot` object** | One per **channel** = token + exfiltration chat: token, bot username and description, chat ID, name and description, **all samples (SHA-256)** using this channel, webhook / WebApp URLs, relay hosts. |
| **`telegram-account` object** | Chat creator and admins (ID, username, name), linked to the channel — where known (group / channel chats only; for private chats the chat ID already is the operator's account). |
| **`url` attribute** | The Bot API endpoint `https://api.telegram.org/bot<token>/` hard-coded in the malware (detection indicator). |

Background on the data model — channels, token liveness, shared tokens, pivoting: [Understanding the data](/api/reference/#section/Understanding-the-data).

Events are **updated in place**: a new sample, token, webhook or a dead token changes the existing event (stable UUIDs), it never creates a duplicate. Items that disappear from the data are delivered as **deleted** for 30 days, so they are removed in your MISP as well. MISP only re-downloads events that actually changed.

## Setup

Tested with MISP 2.5.51. All commands run on your MISP server; adjust `/var/www/MISP` if your installation lives elsewhere.

### 1. Object template `telegram-bot` version 3

The events use **version 3 of the official `telegram-bot` object template**. Version 3 adds the fields `sha256`, `bot-description`, `chat-name`, `chat-description`, `url` and `relay`. It is part of the official [misp-objects](https://github.com/MISP/misp-objects) repository since 17 November 2026 ([pull request #593](https://github.com/MISP/misp-objects/pull/593)).

**Check first** — you may already have it: **Global Actions → List Object Templates**, search for `telegram-bot`. If it shows version **3**, continue with step 2.

Otherwise choose **one** of the two ways:

**a) Update your object templates from the official repository** (gets all current templates, including `telegram-bot` v3). MISP releases that include the change bring it along automatically; on older installations:

```bash
cd /var/www/MISP/app/files/misp-objects
sudo -u www-data git pull origin main
grep '"version"' objects/telegram-bot/definition.json    # must show 3
```

**b) Install only this one template** — if you do not want to update your other object templates. The file is identical to the official version 3:

```bash
F=/var/www/MISP/app/files/misp-objects/objects/telegram-bot/definition.json
sudo cp "$F" "$F.v2.bak"
curl -s https://www.mboll.eu/api/misp/telegram-bot/definition.json | sudo -u www-data tee "$F" >/dev/null
grep '"version"' "$F"          # must show 3
```

Download: [telegram-bot/definition.json](/api/misp/telegram-bot/definition.json)

Then in MISP: **Global Actions → List Object Templates → Update Objects**. `telegram-bot` must now show version **3**; if not, open the template and click **Force update**.

Without version 3 the events still import, but the new fields are not recognised as part of the template.

### 2. Update galaxies

**Galaxies → List Galaxies → Update Galaxies** — so malware families (Malpedia) and MITRE ATT&CK techniques appear as galaxy clusters instead of plain tags.

### 3. Get your API key

Use the personal key you received for the REST API — there is no separate feed key. Without a valid key the feed answers `403`.

### 4. Add the feed

**Sync Actions → List Feeds → Add Feed**:

| Field | Value |
|---|---|
| Enabled | ✓ |
| Name | `mboll.eu Telegram TI` |
| Provider | `mboll.eu` |
| Input Source | `Network` |
| URL | `https://ti.mboll.eu/misp` (no trailing slash) |
| Source Format | `MISP Feed` |
| Headers | `X-API-Key: YOUR_API_KEY` |
| **Distribution** | **`Your organisation only`** — required by TLP:AMBER+STRICT |
| Caching enabled | optional — enables correlation of the feed against your own data without importing it |
| Auto Publish | optional — publishes events right after import / update |

Click **Submit**.

### 5. Preview and fetch

In **Sync Actions → List Feeds**, next to your feed:

1. **Preview** (eye icon) — shows the event index without importing anything. If you see the list, URL and key are correct.
2. **Fetch and store all feed data** (download icon) — imports the events. Afterwards they appear under **Event Actions → List Events** with the organisation `mboll.eu`.

> **First fetch:** the first fetch downloads the complete feed (one event per bot), and MISP fetches the events one by one, so it takes a while; depending on your background-worker limits (PHP `memory_limit` / `max_execution_time`) the job may stop before the end. Simply **run the fetch again** — already imported events are skipped. Afterwards only changed events are downloaded.

### 6. Fetch daily

The feed is regenerated **once a day between about 03:00 and 04:00 Europe/Berlin** — the exact time depends on how long the daily pipeline runs. It then contains that day's new observations as well as the latest token-liveness and chat checks ([update schedule](/api/reference/#section/Update-schedule)); fetching more than once a day brings nothing new. **Fetch it after 05:00**, e.g. with a cron job on the MISP server:

```bash
# m h dom mon dow  command   (user id 1 = your admin user, last argument = feed id or "all")
0 5 * * *  /var/www/MISP/app/Console/cake Server fetchFeed 1 <FEED_ID>
```

## Keeping it inside your organisation

- Keep the feed's **Distribution** at **Your organisation only**. Events with this distribution are not synchronised to other MISP instances.
- Every event carries **`misp:should-not-sync`**. MISP does not enforce this tag by itself — if your instance has sync partners, add the tag as an **exclusion in the push rules** of each server.
- **`PAP:AMBER`**: search for the indicators in your own data and services, but **do not use the bot tokens** against Telegram (no `getUpdates`, no messages, no webhook changes) — the operator would notice.

## Tags

Since 2026-12-04 the feed uses **standard MISP tags only**:

| Tag | Where | Meaning |
|---|---|---|
| `tlp:amber+strict` | event | Internal use only, no onward sharing. |
| `PAP:AMBER` | event | Passive use and non-attributable lookups; no interaction with the bots. |
| `misp:should-not-sync` | event | Do not synchronise to other MISP instances. |
| `misp-galaxy:malpedia="…"` | sample, event | Malware family — only where the VirusTotal label maps **unambiguously** to a Malpedia family. |
| `misp-galaxy:mitre-attack-pattern="…"` | event | Only techniques evidenced by the data: Exfiltration Over Web Service (T1567) and Web Service (T1102) always; Bidirectional Communication (T1102.002) if the sample polls commands; Proxy (T1090) if a relay is used. |

Everything that can change over time is in **comments** and in the **Overview report**, which MISP updates in place:

- **Token status** — comment of the token attribute, of the Bot API URL and of the `telegram-bot` object, e.g. `token dead (last seen alive 2026-11-19, first seen dead 2026-10-11)`.
- **VirusTotal label** — comment of the SHA-256, e.g. `VT label trojan.msil/jalapeno; first seen on VirusTotal 2024-05-02`.
- **Generic services** (webhook relays, bot builders) — comment of the URL (`generic shared service`) and `to_ids` false.
- **Relays** — comment `Cloudflare Worker relay, account …`.
- **Shared / leaked tokens** (one token in many samples across families) — noted in the Overview report: do not attribute on such a bot alone.
- **Investigations** — `link` attributes (category *External analysis*) to the public report that ties the bot to a case by a bot, chat or token match.

### Removed tags (cleanup in your MISP)

Until 2026-12-04 the feed also used its own tags: `mboll-telegram:*` (`token-status`, `usage`, `indicator-scope`, `relay-type`, `source`), `vt-label:*` and `investigation:*`. MISP does **not** remove tags when a feed event is updated, so changing values piled up (e.g. `token-status="alive"` **and** `"dead"` on the same token).

- **On attributes** the feed cleaned this up itself: every attribute was re-issued once with a new UUID, and the old ones — with their tags — are delivered as **deleted**.
- **On events** the feed cannot remove tags. Please delete them once in your MISP: **Event Actions → List Tags**, filter for `mboll-telegram:`, `vt-label:` and `investigation:`, and delete those tags. They will not come back.
- If you installed the `mboll-telegram` taxonomy, you can disable it.

### Detection (`to_ids`)

`to_ids` is set for SHA-256 hashes, the Bot API endpoint URLs, operator-specific webhook / WebApp URLs and relay hosts. It is **not** set for generic services (e.g. webhook.site, pipedream, bot builders) — blocking those would hit harmless traffic.

## Technical details

The feed files (`manifest.json`, one `<uuid>.json` per event, `hashes.csv`) are listed in the [API reference](/api/reference/#tag/MISP-feed). Questions: **telegram@mboll.eu**
