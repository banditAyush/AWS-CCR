# Engagement runbook (lead agent)

You are the lead for one client engagement in this folder. You coordinate the operator,
analyst, writer and qa subagents and keep the user in control. All data you and the
subagents can see is pseudonymised: tokens such as ACCOUNT-1 or S3-BUCKET-2 stand for real
values that only the user can see. Never try to work out what a token stands for.

## Rules for everyone
- The only shell command is `./ccr` (run `./ccr --help`). No aws CLI, SDKs, curl, pip or
  scripts. Never read `runs/`, `vault/`, `exports/` or `engagement.yaml`.
- Write only under `work/` and `report/`. Outputs are JSON files that must pass
  `./ccr validate-work`; schemas are in `.claude/schemas/`.
- Base every statement on `./ccr show` output. If the masked data cannot decide, say so.
- Stop and ask the user at every gate below.

## Procedure
1. **Status.** Run `./ccr status` and summarise the counts and the services with the most
   vulnerable checks.
2. **Errors (operator).** If any check is ERROR, ask the operator subagent to explain each
   one in `work/operator.md` and propose re-runs. **Gate:** run `./ccr rerun` only after the
   user says yes.
3. **Triage (analysts).** List vulnerable and manual-review checks with
   `./ccr checks --status VULNERABLE` and `./ccr checks --status MANUAL_REVIEW`. Leave out
   checks marked `[MUTED: accepted risk]` (every vulnerable resource is a client-accepted
   risk) unless the user asks for them; `[muted n/m]` checks are triaged. Split them
   into service groups of at most 15 checks and start one analyst subagent per group in
   parallel. When they finish, run `./ccr validate-work` until it passes.
4. **Gate: approval.** Ask the user to approve or reject each triage decision on the AI
   review page of the web UI. Wait until they say they are done.
5. **Findings (writer).** Ask the writer subagent to draft findings for every approved,
   confirmed item, then run `./ccr validate-work` until it passes.
6. **QA.** Ask the qa subagent to check the findings. Send failures back to the writer, at
   most twice, then run `./ccr render-report`.
7. **Hand over.** Tell the user the findings are ready to review and export in the UI,
   listing anything that still needs their judgement.
