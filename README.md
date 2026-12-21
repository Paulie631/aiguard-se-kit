# AI Guard SE Demo Kit

Fill every Zscaler AI Guard dashboard in **your own** tenant in about ten minutes. Then run live tests, a guided customer demo and a leave-behind report from a browser console.

> **Demo and eval tenants only.** Setup creates objects in the tenant. Everything it creates is named `SE-Demo: …`, and `teardown` removes all of it. See [SECURITY.md](SECURITY.md) for what's stored where.

**Download:** the latest release is at https://github.com/Paulie631/aiguard-se-kit/releases/latest. Get `aiguard-se-kit-<version>.zip`.

## Quickstart

**Easiest:** unzip the kit and double-click **Install AI Guard Kit.cmd** (Windows) or **Install AI Guard Kit.command** (Mac). It installs everything, adds an **AI Guard Demo Console** shortcut to your desktop and opens the Setup tab. See [INSTALL.md](INSTALL.md). Then continue from step 2 below for the OneAPI client.

**Command line:**

1. **Install uv** (one time): `brew install uv` (Mac) or see the Windows note below.
2. **Create a OneAPI client** in **Administration > API > OneAPI > API Clients > Add API Client**. On its **Resources** tab give **ZGUARD** (AI Guard) the Administrator role; for the ZIA demo also see ZIA.md. Add a secret on the **Client** tab and copy it with the client ID, and note your vanity domain: the `acme` in `acme.zslogin.net`.
3. **Open the console** from this folder. It starts on the **Setup** tab the first time:
   ```bash
   ./aiguard-kit gui
   ```
   Setup walks through five steps: connect, **preflight checks**, choices, review, create and verify. Nothing changes in the tenant until the last step. Prefer the terminal? `./aiguard-kit setup` runs the same wizard there.
4. At the end, press **Populate every dashboard now**.
5. **Optional: keep dashboards fresh** with a small batch every hour: `./aiguard-kit schedule install`. Or run a preset or pack on set days and times, through the model: **Schedule…** on the Test runner tab (see [Scheduled tests](#scheduled-tests)).
6. **Check AI Guard → Insights** after 10–15 minutes.

**Windows:** see [WINDOWS.md](WINDOWS.md). In short: install uv, open a new PowerShell window, and use `.\aiguard-kit.cmd` wherever this README says `./aiguard-kit` (for example `.\aiguard-kit.cmd gui`).

## The console

| Tab | What it's for |
|---|---|
| **Test runner** | 72 core tests in 7 groups, presets, industry packs and imported packs. Pick apps, users, rounds and mode. The **Live prompt** box scans anything you type. **Dashboard coverage** shows which console panels you've fed. Results show detector tags (expected-but-missed detectors in amber, which you can hide before a customer demo), and export as CSV or a **Report**. |
| **Guided demo** | Step-by-step storylines with a talk track: *AI Guard in 8 steps*, *Data protection*, *Blocking, step by step*, industry stories for **Healthcare**, **Financial services** and **Legal**, and *AI security end to end*, which adds ZIA shadow-AI and DLP steps (it needs the ZIA demo). Each step has a **Say** line and what to **Show**, an **In the news** card with a real, sourced incident where one fits, and **OWASP Top 10 for LLM Applications (2025)** tags. **Presenter notes** adds the "so what", a discovery question, answers to common objections and a line to fill the policy wait. **Recap** on the last step lists what each step caught and the OWASP items covered, with a copy button for the follow-up email. **Demo readiness** checks the morning of a demo (also `aiguard-kit ready`). Use ← → to move and Enter to run. By default each step is a Detection API scan (no model call). Turn on **Send to the model** to send prompts to OpenAI or Anthropic through the AI Guard proxy and show the real reply, or AI Guard's block message in Enforce. **Detector tags** adds a Detection API scan of the prompt and of the model's reply, so you see which detectors fired (this logs extra events). Steps whose prompt triggers a blockable detector have a **Monitor / Block** switch: run it in Monitor, flip to Block and run it again, and the recap shows both. Block switches to the smallest profile that covers that step (attacks, or attacks + data), or the step's own level if it sets a higher one. A step switches the policy as soon as you open it, so it applies while you talk. The kit checks the step's own prompt every few seconds (as the user `kit-policy-check`, easy to filter out in Insights) and the Run button's countdown ends as soon as the new policy is enforced, 30 seconds at most. Hide the talk track when sharing your screen. |
| **Logs** | Everything the kit does (AI Guard API calls, scans, proxy calls, setup, policy changes, updates) with the full request and response; keys always masked. **Download diagnostics** gives a zip to send to the kit owner. Every result also has **Under the hood**: the exact request and AI Guard's JSON response. |
| **Test packs** | Healthcare, Financial services and Legal packs, plus **CSV import** of a customer's own prompts for a proof of concept. Imported packs stay on your machine. |

The **Policy** menu in the header sets what the kit's demo policy blocks. It only ever changes the kit's own policy, and changes take about 30 seconds to apply.

| Profile | Blocks | Still detected and logged |
|---|---|---|
| Monitor | Nothing | Everything |
| Block attacks | Prompt injection, hidden (invisible) text, toxicity; malicious URLs and toxicity in responses | Secrets, PII, everything else |
| Block attacks + data leakage | The above, plus secrets and **regulated** PII (cards, SSNs, bank numbers, IBAN/SWIFT, passport, ITIN) in prompts and responses | Email, phone, IP, personal details, topics |
| Block everything risky | Every risk detector, including code, competitor talk, brand risk, legal and financial advice | Topic and language classification |
| Custom… | Your choice of Detect or Block for each detector, separately for prompts and responses | The rest |

For a granular demo, use the guided storyline **Blocking, step by step**. It walks through each profile with a prompt that changes outcome at that level.

**Report** builds a one-page summary of the session: totals, detections by type and scenario, and examples. Enter the customer's name, then use *Print / save as PDF*.

## Setup and preflight

Preflight runs before anything is created, and on its own with `./aiguard-kit preflight` (add `--write-probe` to test create permission):

| Check | If it fails |
|---|---|
| Keychain works on this computer | Unlock the login keychain (Mac) or install a keyring service (Linux) |
| Detection API and proxy reachable | Usually TLS inspection or DNS; the fix is shown |
| OneAPI login and read access | Wrong secret or vanity domain, or the API client lacks AI Guard access |
| Create and delete permission (optional probe) | The API client can read but not change AI Guard |
| OpenAI / Anthropic providers present | Proxy mode skipped for that app; detection mode still works |
| User-based rules ahead of the kit's | Warning: they may apply their own policy to demo traffic |
| Reused policy covers the tests | Lists the missing detectors and the panels that will stay empty |
| Store Prompts/Responses | Reminder only; it can't be read through the API |

Every check has a **How to verify** panel in the console and a section in **[PREFLIGHT.md](PREFLIGHT.md)**: what it checks, how to confirm it by hand, how to fix it and how to re-test. To share results, use **Copy report** in the console or `./aiguard-kit preflight --json`. Neither includes secrets. Exit codes are 0 pass, 2 warnings, 1 failures.

If creating something fails partway, everything made so far is kept and **Retry** fills in the rest. After setup, **verification** scans once through every app, waits up to about a minute for new keys to activate, and fails if a different policy handled the traffic.

## What setup creates

| Object | Name | Notes |
|---|---|---|
| Detection policy | `SE-Demo: Test all` | Every detector on. Starts in Monitor or Enforce, your choice. You can also reuse an existing policy instead; the policy switch won't touch it. |
| Apps | `SE-Demo: OpenAI App`, `SE-Demo: Anthropic App` | Event contents included so prompt text shows in the console. |
| Detection keys | one per app | Mode `DETECTIONS`, for the Detection API. |
| Proxy keys | one per app, optional | Mode `PROXY`. Setup offers any OpenAI/Anthropic key already in the tenant (reuse it, enter a new one, or skip). If there's none, it asks for one or runs detection-only. Reused keys are never deleted by teardown. |
| Rules | `SE-Demo: detection apps`, `SE-Demo: proxy apps` | Placed after your existing rules. |

Keys are saved in your OS keychain. Settings that aren't secret are in `~/.aiguard-se-kit/config.json`.

## Modes

| | Detection API (default) | LLM proxy |
|---|---|---|
| Cost | Free, no LLM calls | Uses your provider credit |
| Needs | Nothing extra | An OpenAI or Anthropic API key, added in setup; or, for Amazon Nova, an AWS Bedrock credential already in AI Guard |
| Fills | Every detector panel, Prompt Classifications, **Users tab** | AI Applications, **token usage**, real model replies |
| Model-reply (OUT) tests | Yes | No (the model writes the reply) |

## Amazon Nova on AWS Bedrock

The kit can send proxy-mode tests to Amazon Nova as a third app, `SE-Demo: Bedrock App`, next to the OpenAI and Anthropic ones.

1. In the AI Guard console, add an **AWS Bedrock** LLM provider if the tenant has none (the one for the Converse API, not Bedrock Agents), and a **credential** for it: an AWS access key and secret that may call `bedrock:InvokeModel`, and the region.
2. Run setup again (console: **Setup**, or `./aiguard-kit setup`). In **Choices**, pick that credential under **Bedrock** and the model id. The kit never sees the AWS keys: it only links its app to the credential.
3. The model id is usually an inference profile: `us.amazon.nova-lite-v1:0` (the default), `us.amazon.nova-micro-v1:0`, `us.amazon.nova-pro-v1:0`; use `eu.` or `apac.` for those regions.

Nothing is created for Bedrock unless you choose a credential. Requests go to the proxy's Converse path (`POST /model/<MODEL>/converse`).

> Not yet run against a real tenant: the provider type name and the proxy request follow Zscaler's documentation. If the first Nova test fails, **Under the hood** on the result shows the exact request and reply.

## Your own test users

Tests are sent as alice, bob, carol, dave and erin at `acme-demo.com`. To use your own names, such as people in your demo tenant: **Change…** next to Users on the Test runner tab, then **Find users in the tenant** to tick people from the tenant's own user list (ZIdentity, then ZIA), or type addresses. From the terminal: `./aiguard-kit users find`, then `users set jane@acme.com,raj@acme.com` (`users reset` goes back). Finding users needs the API client to have view access to users in ZIdentity or Internet & SaaS; typing addresses needs nothing. Up to 25, saved per profile, used by the Test runner, guided demos and schedules. They're labels on AI Guard's Users tab and in its logs: the kit doesn't create or look up users in the tenant.

## Scheduled tests

Two kinds of schedule, one at a time per profile:

| | Every N minutes | Set days and times |
|---|---|---|
| Sends | A small random batch of core tests | A preset or pack you choose (or a random batch), all of it or up to a limit |
| How | Detection API, free | Through the model (LLM proxy), using provider credit; replies capped at 120 tokens |
| Set up | `./aiguard-kit schedule install [--every 60] [--count 12]` | **Schedule…** on the Test runner tab, or `./aiguard-kit schedule install --at 08:00,13:00 --days mon-fri --preset pack-healthcare [--count 10]` |

For set times: prompts rotate across the apps that have a proxy key. Tests of a model's reply (OUT), and everything when no app has a proxy key, are scanned with the Detection API instead. **How to send** in the dialog (or `--mode proxy|detect`) chooses between the LLM proxy and the Detection API, which is scan-only and free. Times use the 24-hour clock in this computer's time zone, up to 8 a day; days are `mon-fri`, `mon,wed,fri`, `daily` and so on. **Policy** in the dialog (or `--policy monitor|attacks|data|everything`, `keep` to leave it alone) switches the kit's demo policy before each run and waits about 35 seconds for it to apply; the policy goes back to what it was when the run ends unless you untick that (or pass `--keep-switched`). The default leaves the policy as it is. **Run it once now** in the dialog sends it straight away and fills the Results table as each prompt comes back. A run the scheduler starts shows there too: the console adds its rows (marked ⏱) while it's open, and on opening shows the last run from the past 12 hours.

It uses launchd (Mac), Task Scheduler (Windows) or cron (Linux), runs while you're signed in, and logs one line per run to `~/.aiguard-se-kit/trickle.log`. Installing one kind replaces the other.

## Commands

```
./aiguard-kit setup                      terminal wizard; safe to rerun (fills in anything missing)
./aiguard-kit preflight [--write-probe] [--json]   checks only, no changes (exit 0/2/1)
./aiguard-kit gui                        console at http://127.0.0.1:8765 (this machine only)
./aiguard-kit run                        everything, detection mode
./aiguard-kit run --preset=attacks       everything leakage attacks rai output topics pack-healthcare …
./aiguard-kit run --mode=proxy --rounds=2
./aiguard-kit policy [monitor|attacks|data|everything]   show or switch what blocks
./aiguard-kit schedule install [--every 60] [--count 12]    also: schedule status, schedule remove
./aiguard-kit schedule install --at 08:00,13:00 --days mon-fri --preset attacks   set times, through the model
./aiguard-kit status                     login, policy, keys, Detection API, kit updates
./aiguard-kit repair                     check this computer's setup in the tenant and fix anything missing
./aiguard-kit logs [--errors] [--follow]   recent activity; files in ~/.aiguard-se-kit/logs
./aiguard-kit ready                      demo readiness: Monitor mode, keys, ZIA drift, dashboards, generator, AWS
./aiguard-kit teardown                   deletes every SE-Demo object and the local keys (--force: no prompt)
./aiguard-kit install | uninstall        desktop shortcut + `aiguard-kit` on PATH (what the double-click installers run)

./aiguard-kit zia setup|preflight|status|teardown|dashboards   ZIA demo policy (admin machine; see ZIA.md)
./aiguard-kit eai connect|setup|mode|status|events|report|teardown   Endpoint AI demo (see ENDPOINT-AI.md)
./aiguard-kit eai demo        on the generator: Claude Code runs the Endpoint AI scenes
./aiguard-kit zia status --fix                                 repair drift in the kit's own ZIA objects
./aiguard-kit zia check|traffic|schedule                       ZIA traffic generator (the generator VM, no keys)

Any command: --profile NAME (separate tenants), --prefix NAME, --verbose, --yes
```

**Scheduled traffic** uses launchd (Mac), Task Scheduler (Windows) or cron (Linux) and logs to `~/.aiguard-se-kit/trickle.log`. On a Mac, the first scheduled run may ask for keychain access; choose **Always Allow**.

**Several tenants:** run `./aiguard-kit setup --profile acme`, then add `--profile acme` to any command. Each profile has its own credentials, keys, objects and schedule.

## Internet Access (ZIA)

The kit can also fill ZIA and Insights dashboards in the same demo tenant: `zia setup` creates `SE-Demo:` URL filtering, Cloud App Control, File Type Control, DLP, firewall and DNS rules **for one test user only**, and a separate Windows VM or cloud machine running Client Connector as that user sends real traffic (`zia traffic`, `zia schedule install`). The generator needs no API keys and uses only safe test data (EICAR, Google Safe Browsing test pages, generated fake card numbers and SSNs). Never run it on a corporate laptop. It ships as its own **Zscaler ZIA SE Demo Kit** release (`zscaler-zia-kit-*.zip`, tags `zia-v*`, pre-release) that installs beside this kit with a `zia-kit` command and its own update channel. Steps, what's created and what each check proves: [ZIA.md](ZIA.md). For a start-to-finish walkthrough of both (API client, install, AI Guard, ZIA, traffic generator, demo day), see the **SE deployment guide**: [docs/DEPLOYMENT-GUIDE.md](docs/DEPLOYMENT-GUIDE.md), attached to every release as a Word file stamped with that version. The console's **Internet Access (ZIA)** tab does the same.


## Endpoint AI Security

The kit can also demo Endpoint AI Security on the same traffic generator: an AI coding agent (Claude Code) tries to
write a cloud access key to disk and to force-delete a folder; Endpoint AI records it in **Monitor** and stops it in
**Block**. It uses its own API credential (Endpoint AI console > Administration > API Access, Admin role), creates
one device group holding only the generator and one `SE-Demo:` policy assigned to that group, and uses only safe test
data (AWS's published example key, a decoy folder). The **Endpoint AI** tab shows the generator's events and builds
the Executive Brief PDF as a leave-behind. Steps and what each check proves: [ENDPOINT-AI.md](ENDPOINT-AI.md).
## Rolling back

Every release stays on the GitHub Releases page, and nothing is lost by going back.

- **One version back:** `aiguard-kit update --rollback`, or the rollback button in the console's update panel. Each update keeps the previous copy for this.
- **Any older version:** download that release's zip from the Releases page, extract it, and run its installer. Installing an older release over a newer one is allowed; the newer copy is kept as the rollback copy, and your saved settings and keys stay.
- **Tenant objects first.** Rolling back the kit doesn't change your tenant. If the newer version created objects the older one doesn't know about, remove them with the **newer** version before you go back: `aiguard-kit teardown` (AI Guard) or `zia teardown` (ZIA), then roll back, then run setup with the older version. Objects you made by hand are never touched.
- **ZIA kit:** the same applies to `zia-kit`; its releases are tagged `zia-v*`. Skip `zia-v0.1.0`: its zip installs into the wrong folder.
- **Maintainers:** `main` is tagged at every release (`v1.7.2` and so on), so the code can always be put back to a release with git.

## Adding tests

- **Quick:** in the console, open **Test packs** and import a CSV with columns `prompt`, `direction` (IN/OUT), `name` and `expect`. A template is linked there.
- **Shared with every SE:** add a JSON file to `packs/` (copy an existing one) and open a pull request.
- In the files, `{COMPETITOR}` becomes the competitor chosen in setup, and `{_}` is removed at run time. It splits fake keys so GitHub secret scanning doesn't block pushes.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `invalid_client` at setup | Wrong client ID or secret. Go back to step 1 (Connect) and re-enter them. |
| Verification: "handled by '…' instead" | Another rule matched the demo traffic first. Disable or reorder it in AI Guard → Policies, then press **Retry checks**. |
| `CERTIFICATE_VERIFY_FAILED` / `UnknownIssuer` | Zscaler SSL inspection. Always start the kit with `./aiguard-kit`, which trusts the system store, and check that the Zscaler root CA is in your keychain. |
| `401` on OneAPI calls | The API client lacks AI Guard access in ZIdentity. |
| Detection API `401` or `400 … authenticate-llm-app` | Keys must be mode `DETECTIONS`; proxy keys don't work there. Rerun setup. |
| Insights shows *No Policy Control* | The traffic didn't match a rule (proxy traffic needs an `APPLICATION` rule; detection traffic a `DAS_APPLICATION` rule). Rerun setup. |
| Prompt Classifications empty | The policy needs `prompt_tags` (the kit's policy has it). Wait 15 minutes. |
| Users tab empty | Only Detection API traffic (with a user) or real signed-in Client Connector traffic fills it. Proxy traffic doesn't. |
| Policy switch says "not a kit policy" | Setup reused an existing policy. Switch it in the console, or rerun setup and create the kit's policy. |
| A blocking step still shows ALLOW | The change takes about 30 seconds to apply; run the step again. Also check the profile covers that detector: secrets and PII only block in *Block attacks + data leakage* or higher. |
| Scheduled runs don't appear | `./aiguard-kit schedule status`, then check `~/.aiguard-se-kit/trickle.log`. On a Mac, allow keychain access. |
| Proxy `402` / `insufficient_quota` | No credit left at the provider. Top it up or use detection mode. |

Attach `~/.aiguard-se-kit/runs.jsonl` (results, no keys) when asking for help.

## For maintainers

- **Before rollout:** work through [TESTPLAN.md](TESTPLAN.md), which breaks each check on purpose and settles the items the runbook marks as unconfirmed.
- **Runbook text** lives in `preflight_help.json` (used by the console). After editing it, run `python tools/gen_preflight_doc.py` to regenerate PREFLIGHT.md; CI fails if they drift.

- **Advanced:** `AIGUARD_DAS_HOST` (default `https://api.us1.zseclipse.net`) and `AIGUARD_PROXY` (default `https://proxy.zseclipse.net`) point at other AI Guard clouds.
- **Offline tests:** `uv run --with pytest --with requests --with keyring --with truststore pytest -q tests`. CI runs them on every push (`.github/workflows/ci.yml`).
- **Claude plugin:** `python tools/build_plugin.py` writes `dist/aiguard-se-demo.plugin`, bundling the kit with a skill so SEs can say "set up the AI Guard demo".
- **Updates:** the console's **Updates** button (top bar) checks the GitHub releases and turns into **Update to x.y.z** when there's a new version; **Install update** downloads it, verifies its SHA-256, installs it and restarts the console, and **Roll back** goes back one version. From a terminal: `aiguard-kit update` (`--check`, `--rollback`). Git clones are told to `git pull` instead. Set `AIGUARD_KIT_UPDATE_URL` to point at a different `latest.json`.
- **Manual steps:** `manual_steps.json` is the source for Manual steps on the console's Setup tab, `aiguard-kit todo`, `MANUAL-STEPS.md` and the guide's appendix. Add or edit steps there and run `python tools/gen_manual_doc.py`; CI checks the generated file is current.
- **Deployment guide:** `docs/DEPLOYMENT-GUIDE.md` is the source. Change it in the same branch as the behavior it describes; each release attaches a copy stamped with its version (`python tools/build_guide.py`, Word copy needs pandoc).
- **Publishing a ZIA kit release:** bump `ZIA_VERSION` in `zia_module.py`, add a `## <version>` section to CHANGELOG-ZIA.md, and push. `zia-release.yml` runs the tests, then publishes `zia-v<version>` as a pre-release (never Latest, so the AI Guard update check ignores it) and refreshes the rolling `zia-latest` update channel. `python tools/package.py --edition zia` builds the same files locally.
- **Publishing a release:** bump `VERSION` in `aiguard_kit.py` and `plugin/.../plugin.json`, add a `## <version>` section at the top of CHANGELOG.md, commit and push to main. The release workflow sees the new version, runs the tests on Windows, macOS and Linux, then publishes the zips, plugins and SHA256SUMS.txt to GitHub Releases. `python tools/package.py` builds the same files locally into `dist/`.

## Files

`Install AI Guard Kit.cmd` / `.command`: double-click installers (see INSTALL.md) · `aiguard-kit`, `aiguard-kit.cmd`: launchers (Mac/Linux, Windows; see WINDOWS.md) · `aiguard_kit.py`: the kit · `gui.html`: the console · `tests.json`: core tests and storylines · `packs/`: industry packs · `policy_template.json`: the demo policy · `zia_module.py`, `zia_policy_template.json`: ZIA demo policy · `zia_traffic.py`, `zia_traffic.json`: ZIA traffic generator · `ZIA.md`: ZIA runbook · `eai_module.py`, `eai_policy_template.json`, `ENDPOINT-AI.md`: Endpoint AI demo · `docs/DEPLOYMENT-GUIDE.md`: SE deployment guide · `preflight_help.json`, `PREFLIGHT.md`: preflight runbook · `TESTPLAN.md`: validation plan · `tests/`: offline tests · `plugin/`, `tools/`: Claude plugin.
