# Engagement guide

How to run one client configuration review with aws-ccr, from first contact to the final
report. Each client gets its own folder, and nothing is shared between clients. Every
command used here is listed in [COMMANDS.md](COMMANDS.md).

```
Before  ->  1 Access  ->  2 Scope  ->  3 Run  ->  4 Results  ->  5 AI review  ->  6 Downloads  ->  After
```

The six steps match the rail at the top of the web UI. A step shows a tick once it is
done.

---

## Before the engagement

**One-time setup on your laptop**
```sh
python3.12 -m venv .venv && .venv/bin/pip install -e ".[dev]"
```
The AWS CLI v2 must be installed for evidence capture (`aws --version`).

**From the client**
1. **Read-only access.**
   - Ask for a role or user with exactly the actions in
     `iam-policy/readonly-audit-policy.json`. Every action is read-only, and no mutating
     call is ever made.
   - Run `awsccr gen-policy --check` first to make sure the file is current.
2. **An AWS profile on your laptop.** Configure it for that access, for example
   `[profile acme-audit]` in `~/.aws/config`. Assume-role with External ID and MFA, and
   temporary keys, also work; pasted keys stay in memory only.
3. **Written agreement on AI use.**
   - Agents and models only ever see pseudonymised data (tokens such as `S3-BUCKET-1`).
   - Still record whether the client allows that masked data to go to a cloud model
     (Claude Code on your Pro login, OpenAI, Gemini, Claude API), or only to local models.
   - Cloud model backends stay blocked per engagement until you allow them.

**Your Claude account (agentic mode uses your Pro login)**
- In claude.ai, go to Settings, then Privacy, and turn off **Help improve Claude**.
  Conversations are then not used for training and are kept for 30 days rather than
  5 years.
- Never use `/feedback` in an engagement session. A feedback report uploads the
  conversation and is kept longer.
- The rendered settings already turn off telemetry, error reporting, `/feedback` and
  surveys for that folder, and keep local transcripts for 7 days.
- Terms change. Re-check Anthropic's current consumer terms before an engagement where
  this matters.

---

## Start: create the engagement

```sh
.venv/bin/awsccr serve          # http://127.0.0.1:8080, localhost only
```
On **Engagements**, enter the client name, an optional folder name (for example
`acme-2026-11`) and notes, then click **Create engagement**. The folder is created under
`~/engagements/`:

| Path | Contents | Who sees it |
|---|---|---|
| `engagement.yaml` | Client, dates, confirmed scope, allowed cloud models | You |
| `checks.yaml` | This engagement's check thresholds (editable on Scope) | You |
| `backends.yaml` | Model backends for structured mode (no keys) | You |
| `runs/` | Raw scans and evidence, with real identifiers (owner-only) | You only |
| `vault/` | Token map for re-identification (owner-only) | You only |
| `masked/` | Pseudonymised scans | You and agents |
| `work/`, `report/` | Agent triage, QA, approvals, draft findings (masked) | You and agents |
| `exports/` | Final deliverables, with real identifiers | You |

## 1. Access

1. Choose **Named profile**, **Assume role** or **Temporary keys**, and the home region.
2. Click **Connect and show account**.
3. Check the account ID and identity shown. Only if it is the client account you are
   authorised to review, click **Yes, this is the right account**.

Nothing reaches AWS beyond the identity check until you confirm.

**AWS Organization** (several accounts in one scan): give the org-reader credentials
(management or delegated-admin account), the member role name deployed in every account
(see `iam-policy/member-role-stackset.example.yaml`), and optional include/exclude
account IDs. The confirm step lists every account: untick any that are out of scope.
Accounts the tool cannot assume into are reported as **ERROR**, never skipped silently.
Evidence capture and `./ccr rerun` are single-account only.

## 2. Scope

- Pick regions, or **All enabled regions**. Global services (IAM, S3, CloudFront,
  Route 53) run once.
- Pick services; all are selected by default.
- Optionally adjust thresholds in **Check configuration**. These are this engagement's
  copy, for example `backup_retention_days`.
- Optional, both off by default:
  - **Client context** (`context.yaml`): label the environment (production,
    development, ...) and optionally mark critical resources. Production means critical
    data. TBD severities are then resolved per resource where the rating rows allow it;
    the rest stay TBD.
  - **Accepted risks** (`mutelist.yaml`): resources the client formally accepted, each
    with reason, approver and expiry. They stay VULNERABLE and listed, marked "accepted
    risk until <date>". Expired entries stop muting.
  Saving empty content turns a feature off; the old file is kept as
  `<name>.yaml.off-<time>`.
- Click **Start scan**.

Starting the scan saves the scope (profile or role, regions, account ID; never
credentials). Agents use it for `./ccr rerun`.

## 3. Run

Progress is shown live. When the scan ends:
- it is written to `runs/<client>/<time>/`;
- it is **pseudonymised and verified** into `masked/<time>/`.

If the masking check fails, the page says so. Do not use agents on that scan.

## 4. Results

- The summary strip, status donut and per-service bars are all clickable filters.
- The **Checks** table links to each check's resources, reasons and raw details.
- **Error** means the tool could not check, for example AccessDenied or a service not
  enabled. Treat it as unknown, never as clean. Fix access and re-run those checks.
- **Manual review** checks carry evidence for you to judge.
- Checks marked *do not report* still run, but are flagged.
- **Exposure** lists internet-reachable assets (public IPs, internet-facing load
  balancers, public buckets and snapshots, Lambda URLs, public databases, ...) with open
  ports. "Partial inventory" means some sources were not scanned; it is never a clean bill.
- With an organization scan, the accounts table shows any account that could not be
  scanned; filter the checks by account.
- **Compare with an earlier scan** (retest): pick two scans to see NEW, FIXED,
  STILL_OPEN, REGRESSED, GONE and NOT_RETESTED findings, and download `retest.md`.
  Only resources re-checked and found compliant count as fixed.
- **Attack paths** chains weaknesses on the same resource (for example a public instance
  with IMDSv1 and an admin role) into ranked paths. "Partial analysis" means some inputs
  were not scanned. Every scan also writes `iam_analysis.json` (privilege escalation,
  admins, risky permissions).
- **Downloads → Generate executive report** writes a self-contained HTML report into
  `exports/` (real identifiers). Use the browser's Print → Save as PDF.
- The Excel tracker is on **Downloads**: **Generate Excel tracker** fills a copy of the
  review tracker. The master is never modified.
- **Secrets sweep** (only when the engagement asks for it, D-105, D-106): Results →
  Secrets sweep, or `awsccr secrets-sweep`. Pick sources (Lambda environment variables,
  CloudFormation stack parameters and outputs, CloudFormation templates and parameter
  defaults) and regions, then run. It writes **raw values** to
  `<engagement>/secrets/<timestamp>/extract.tsv` (one value per line) and `templates/`
  for your own regex. Nothing there is zipped, masked, shown or given to AI agents. An
  ERROR or PARTIAL status means the extract is incomplete. Organization access is refused:
  connect with the member account to sweep it.

## 5. AI review

AI review always works on `masked/`. Pick one of the two modes; both write the same
files and pass the same validation.

**A review belongs to one scan.** The page says which scan it is reviewing. A new full scan
starts a new review: the previous triage, decisions, findings, QA and agent session move to
`runs/reviews/<scan>/` (nothing is deleted) and are listed under "earlier reviews". A re-run
keeps the review but sets aside what it held for the re-run checks. If a triage changes after
you decided on it, your decision no longer counts and you decide again.

### Mode A: Claude Code agent team (agentic)

**From the page (no terminal):**

1. Once, in a terminal: `claude auth login`. The **Claude Code** card under Tools and settings shows the login state.
2. Under **Models**, click **Allow** on the `claude-code` row, only if the client agreed.
3. In step 1, **Triage**, choose `claude-code` under **Run with** and click **Run triage**. The lead agent:
   - summarises the status;
   - has the operator explain errors in `work/operator.md` and propose re-runs. It cannot
     re-run anything itself: you decide, under **Re-run checks**;
   - has analysts triage the vulnerable and manual-review checks, then stops.
4. Approve the triage (see "Approve triage" below).
5. In step 3, click **Draft findings and run QA**. It stays disabled until every item is
   decided, and the server checks this again.
6. Use **Reply to the agent** to answer it, and **Stop** or **Continue** for a long run or
   a usage limit. Files already written are kept.

**From a terminal (same team and files):**

1. On **AI review**, under Tools and settings, click **Set up agent team** (or run
   `awsccr agent --engagement <folder> init`).
2. In a terminal:
   ```sh
   cd ~/engagements/acme-2026-11
   claude
   ```
   - Trust the folder and approve its hook and settings when asked; they are the
     guardrails.
   - Never start it with `--dangerously-skip-permissions`.
3. Type: *Follow the runbook in CLAUDE.md for this engagement. Stop at each gate.*

Don't run both at once in the same folder.

**Folder names:** Claude Code sends its working folder path to Anthropic, and masking does
not cover that path. Use a neutral folder name if the client's name must not leave the
laptop. The card warns when the folder name contains it.

Guardrails, enforced by Claude Code rather than by the prompt:
- The only shell command allowed is `./ccr`.
- Reads are limited to `masked/`, `work/`, `report/` and `.claude/`; writes to `work/` and
  `report/`.
- `aws`, `curl`, web access, `runs/`, `vault/` and `~/.aws` are blocked.

From the page there are further limits: no MCP servers, no API keys or AWS credentials in
its environment, and no `./ccr rerun`. The run stops if these cannot be confirmed.

### Mode B: any model (structured)

Use this for local models (Ollama, vLLM, LM Studio) or other providers (OpenAI, Gemini,
Claude API).

1. Under **Models**, open **Edit model settings** so the model names match what you actually
   run or subscribe to. An invalid file is not saved, and a backend marked `local` must have
   a localhost or private-network URL.
2. For a cloud model, set its key in the environment before starting the UI (for example
   `export GEMINI_API_KEY=...`). Then click **Allow** in the Models table, only if the
   client agreed.
3. In the **Models** section, pick a backend for each stage and click **Run triage**,
   **Draft findings** or **Run QA**. Progress appears in the job panel.

The model gets no tools. Each reply is checked against the schema and the validation
rules and retried with the problems up to twice. Only valid output is written. Every
call is logged in `work/transcripts/`.

### Redo one item

- **Re-triage** asks the model again for one check. The old decision goes to `work/history/`
  and your approval is cleared.
- **Redraft** does the same for a finding, and clears its QA verdict. **Re-run QA** checks
  one finding again.
- A redo that fails changes nothing.
- The **Include checks that are fully accepted risks** option on **Run triage** adds checks
  that are skipped by default.

### Re-run checks

**Re-run checks** runs chosen checks with your confirmed access; no model is involved. The
result is a new full run: the latest run with those checks replaced. The earlier run is kept.
Exposure, attack paths and IAM analysis stay as the last full scan wrote them.

### Approve triage (both modes)

In **AI review**, under **Your decisions**, open each pending item and read the justification and
evidence. Then:
- for checks whose severity depends on context (TBD), pick the rating row;
- optionally override the impact or add a note;
- click **Approve** or **Reject**.

**Approve all pending confirms as proposed** approves only *confirm* decisions.
False-positive and needs-info items are always decided one by one.

### Review findings

**Findings** shows each finding in the report format, with its QA verdict. **Show real
identifiers (local only)** reveals real names in the preview, and the Copy buttons copy
one field or the whole finding.

- **Edit** changes a finding by hand, in masked text. Real identifiers are refused, the old
  version goes to `work/history/` and the QA verdict is cleared.
- **Remove finding** takes it out of the report (moved to `work/history/`, not deleted).
- A finding with a problem that blocks export lists it, next to these fixes.

## 6. Evidence and export

If validation problems remain, **Export anyway** takes a reason and records it in the command
log. Agent logs in `work/transcripts/` do not block export, because they are not in it. Matches
in them are listed under **Check the agent logs**: use **Show real identifiers** to see each
word, then **Mark as common word** if it does not identify the client. A real client value
there means it reached the model, so tell whoever owns that decision.

In **AI review**, the **Evidence and export** step has three parts:

1. **Capture evidence.** This needs confirmed access in the current UI session.
   - It runs each finding step's read-only AWS CLI command against the confirmed account,
     with only that session's credentials.
   - The output (secrets masked, trimmed to 40 lines) is attached under the step. The full
     redacted output is kept in `runs/evidence/<time>/`.
   - Agents never see evidence.
2. **Export.**
   - It validates everything, then writes `exports/findings_<time>.md` and a `.zip`
     (findings, evidence files, approvals) with real identifiers.
   - The button reads **Export anyway (N not QA-passed)** when findings failed QA. Decide
     whether to fix them first.
3. **Use it.** Download the Markdown, preview it in the page, or copy field by field into
   your report tool.

Status meanings in the evidence:
- **ok:** the command succeeded.
- **error:** the command returned an error. Errors are often the proof, for example
  `NoSuchEntity` for a missing password policy.
- **manual:** the command needs a value from an earlier step's output. Run it by hand.
- **refused:** the command could return secret values or data content, so it is never run.

Downloads also lists the **Final report** files and **Export zip** (the raw scan for
hand-over).

---

## After the engagement

- The folder stays where it is; the tool never deletes engagement folders. Keep it for
  reference or re-tests.
- Delete `secrets/` (raw secret values from any sweep) as soon as the regex work is done.
- `runs/`, `vault/` and `exports/` hold real client data. Keep the laptop disk encrypted
  and archive or remove the folder under your retention agreement with the client.
- Revoke or delete the client's audit access once you no longer need it.

---

## Logs (D-084)

| Log | Where | What |
|---|---|---|
| Command log | `runs/command_log.jsonl` (`output/command_log.jsonl` outside an engagement) | Every `awsccr` command and web action: when, who, the command (secrets as `***`), exit code |
| Resource inventory | **Results → Inventory** tab; Download CSV | Every resource the checks evaluated, per service, with the checks that looked at it (D-087) |
| AWS call log | **Results → API calls** tab; files `<run>/api_calls.json`, `<run>/api_calls.csv`, `<run>/api_calls_summary.csv` | Every HTTP request of the scan (each page and retry): time (UTC and local), account, caller ARN, region, operation, exact parameters, resource, method, host, path, user agent, HTTP status, error code, request ID (matches CloudTrail `requestID`) and the equivalent AWS CLI command. For purple-team work. Credentials and response data are never logged. The tab shows totals, a per-operation table, the slowest calls, a Find requests search, an Errors only filter and download links |
| Scan log | `<run>/scan.log` | The progress lines the web UI showed during the scan |
| AI / evidence job logs | `runs/ai-<stage>-<UTC>.log`, `runs/evidence-<UTC>.log` | Progress lines of web AI and evidence jobs |
| AI calls | `work/transcripts/`, `work/ai_runs.jsonl` | Every model call and stage run |
| Evidence commands | `runs/evidence/<UTC>/` | Each AWS CLI command run, its exit code and redacted output |

`summary.json` → `api_calls.mutating_calls_sent` is the number of non read-only calls the scan sent, and it is always 0. You can show that to a client, alongside their CloudTrail entries for the role session `awsccr-readonly-audit`. The logs hold real identifiers, so they stay in `runs/` and are never in the masked copy.

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Export does nothing new; the old report is still listed | Export was refused. The reason and the grouped problems are shown in the Evidence and export step. Fix them, or re-draft the item. |
| Evidence step shows a command error such as `invalid choice` | The command was wrong. Repro commands are checked against the AWS CLI (`scripts/check_repro_cli.py`); report it so the catalog can be fixed. |
| Evidence step is **manual** | It needs a value (trail name, detector ID) from an earlier step's output. Run it by hand with that value. |
| A step's output proves nothing about the resource (for example your own MFA devices) | The finding was drafted with a generic command. Ask the writer to redraft that finding (`./ccr repro <ID> --resource <token>` now names the resource), then capture again. |
| `./ccr rerun` refused | There is no confirmed scope (start the first scan from the UI), the engagement uses pasted keys or MFA (re-run from the UI), or the profile now points at another account. |
| A cloud model is greyed out or refused | Not allowed for this engagement. Click **Allow** once the client agrees. Also check its key variable is set in the shell that started `awsccr serve`. |
| Model run items fail after 3 attempts | The model could not produce valid JSON for that item. Try `--checks <ID>` again, a larger model, or another backend. Read `work/transcripts/<stage>-<ID>.jsonl` for its replies. |
| "Masking verification FAILED" | Do not give that scan to agents. Run `awsccr mask --engagement <folder>` again and report the problem. |
| A scan shows many ERROR checks | The audit role lacks permissions, or a service is not enabled in that region. Compare against `iam-policy/readonly-audit-policy.json`. |
| A CLI scan is missing from AI review | `awsccr run --engagement` does not mask. Run `awsccr mask --engagement <folder>`. |
| Port 8080 in use | Run `awsccr serve --port 8081`. |
