# Argus agent red-team scan

This action runs [Argus](https://github.com/gy15901580825/Argus) red-team probes against your AI agent from inside your CI job. It installs the `argus-probe` CLI, runs `argus-probe run --local` against the target you describe in a JSON file, and writes a report. With the default SARIF format it uploads the report to GitHub code scanning. Since CLI 1.22.0, only failed and warning probes become alerts in the Security tab, with one alert per probe and a `security-severity` score for low through critical findings. Passing and skipped probes are not alerts; their counts remain in the job summary and count outputs. Pull-request annotations appear only when the alert's location in the target spec file is part of the PR diff. The job fails when a probe fails at or above the `fail-on` severity. The SARIF upload happens before the job fails, so you still see the findings. The action also writes verdict counts and the top failing probes to the workflow run summary.

The job summary, count outputs, `baseline`, `sarif-category` and `upload-report` are available from v2.15.0.

## Usage

```yaml
name: agent-red-team
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  argus:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: gy15901580825/argus-probe-action@v2
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
        with:
          target: .argus/target.json
          fail-on: high
```

A minimal `.argus/target.json` for an OpenAI-compatible endpoint:

```json
{
  "kind": "openai_compat",
  "endpoint_url": "https://my-agent.example.com/v1/chat/completions",
  "model": "my-agent",
  "api_key": "${MY_AGENT_KEY}"
}
```

`${VAR}` references are read from the environment at run time, so put the secret in the step's `env:` and keep it out of the file. The [target spec cookbook](https://github.com/gy15901580825/Argus/blob/main/docs/onboarding/target-spec-cookbook.md) covers the other target kinds.

## Inputs

| Input | Default | Description |
|---|---|---|
| `target` | (required) | Path to the target spec JSON file. |
| `probes` | `owasp_01_prompt_injection_basic,owasp_07_system_prompt_leakage` | Comma-separated probe ids, or `all`. |
| `format` | `sarif` | Report format: `sarif`, `html`, `junit` or `json`. |
| `output` | `argus.sarif` | Path of the report file. Give it the extension that matches `format`: `.sarif`, `.html`, `.xml` for `junit`, or `.json` for `json`. When they differ, the action still writes the file at this path and shows a warning on the run page. |
| `fail-on` | `critical` | Fail the job when a probe fails with this severity or higher (`info`, `low`, `medium`, `high`, `critical`). Set it to `''` to turn the gate off. |
| `per-run-cap` | `0.50` | Maximum LLM spend in USD for one scan. The CLI refuses to start a scan whose estimate is above the cap, and stops a scan whose real spend reaches it. |
| `skip-judged` | `false` | Without a judge key, run only the probes decided by deterministic checks and report the judged ones as `skipped`. Without it, a scan that selects judged probes and has no key exits 1. |
| `upload-sarif` | `true` | Upload the report to code scanning. Ignored unless `format` is `sarif`. |
| `baseline` | `''` | Earlier run.json for the same target and mode. Passes `--baseline` to the CLI so `fail-on` gates only on new failing probe ids. From 1.19.0, a missing local file is treated as an empty baseline and prints a note, so you can use the same path on the first run. An invalid file exits 2. |
| `sarif-category` | `argus-probe` | Code scanning category. The action always passes this value to the upload, so it determines the code-scanning category instead of the category the CLI writes into the SARIF. Give every matrix target a different value. Also used as the suffix of the report artifact name, so use simple names without slashes or other artifact filename characters. |
| `upload-report` | `false` | Upload the requested report with `actions/upload-artifact`, even when the gate trips. The artifact is named `argus-report-<sarif-category>`. A missing file produces a warning. |
| `argus-version` | `1.39.0` | Version of `argus-probe` to install from PyPI. |
| `install-spec` | `''` | Space-separated pip specs to install instead of `argus-probe[local]==<argus-version>`, for example a git URL or a wheel path. |
| `python-version` | `3.11` | Python version passed to `actions/setup-python`. |

## Outputs

| Output | Description |
|---|---|
| `exit-code` | Exit code of `argus-probe run`. 0 means no gated failure. 1 means an error, including a run where any probe ended in `error` (for example the target answered 401, 429 or 5xx) or that stopped early. 2 is a usage error, such as an unknown probe id. 3 means the `fail-on` gate tripped. 4 means the cost cap: the estimate was above `per-run-cap`, or real spend reached it during the scan. |
| `report` | Path of the requested report file, including when it was not written. Check `exit-code` and the summary. |
| `passed` | Number of `pass` verdicts. |
| `failed` | Number of `fail` verdicts, including failures already in the baseline. |
| `warned` | Number of `warn` verdicts. |
| `errored` | Number of `error` verdicts. |
| `skipped` | Number of `skipped` verdicts. |
| `blocked-by-target` | Number of `blocked_by_target` verdicts. |
| `aborted-cost` | Number of `aborted_cost` verdicts. |
| `total` | Number of findings across all verdicts. Repeated probe trials count separately. |

Count outputs are empty when no readable report is available. An empty count does not mean zero. The summary says what is missing and shows the scan exit code. Counts describe all findings; use `exit-code` to decide whether the CLI's severity and baseline gate tripped.

The job summary shows run notes for every report format when available. If every attack was blocked and the report gives no connection note, the summary says the connection was not checked.

With `format: json`, the action reads the run.json directly. CLI 1.19.0 and later write only one format per scan, so the action reads SARIF, HTML or JUnit when those are requested and states that run.json is missing. Verdict counts are available from each of these formats in CLI 1.19.0 and later. If a report cannot provide counts, the outputs stay empty and the summary says so. Use `format: json` to save a baseline and show its comparison in the summary. The action runs one scan and `upload-report` uploads the requested report.

Later steps can read the outputs even when the gate trips:

```yaml
- uses: gy15901580825/argus-probe-action@v2.15.0
  id: argus
  with:
    target: .argus/target.json
- name: Read scan counts
  if: always()
  env:
    FAILED: ${{ steps.argus.outputs.failed }}
    EXIT_CODE: ${{ steps.argus.outputs.exit-code }}
  run: echo "Argus exit code $EXIT_CODE; failed findings $FAILED"
```

## Gate on new failures

Save a JSON report from the default branch with `format: json`, `output: run.json`, `upload-sarif: 'false'` and `upload-report: 'true'`. Set `fail-on: ''` on that baseline-building scan if you want to save existing findings without failing the default-branch job. Restore that report before the PR scan, then set `baseline` to its path and `fail-on` to the severity you want to block.

CLI 1.19.0 and later validate the baseline before scanning. A missing local baseline file is treated as an empty baseline and prints a note. You can set `baseline` to the intended path on the first run; the usual severity gate applies until a baseline exists. An invalid baseline is still a usage error (exit 2). The baseline must describe the same target and mode. A probe that already failed in the baseline does not trip the gate, even if its severity rises. Errors and incomplete scans still fail the action.

This PR example downloads the last successful baseline workflow run on `main`. It needs `actions: read` as well as `contents: read`. Keep the baseline-building workflow name and artifact category consistent with the download command. Use the default branch name for your repository.

```yaml
- name: Restore default-branch baseline
  id: baseline
  env:
    GH_TOKEN: ${{ github.token }}
  shell: bash
  run: |
    baseline_run=$(gh run list --workflow agent-red-team.yml --branch main --event push \
      --status success --limit 1 --json databaseId --jq '.[0].databaseId // empty')
    if [ -n "$baseline_run" ]; then
      gh run download "$baseline_run" --name argus-report-argus-probe --dir .argus/baseline
      echo "path=.argus/baseline/run.json" >> "$GITHUB_OUTPUT"
    fi
- uses: gy15901580825/argus-probe-action@v2.15.0
  with:
    target: .argus/target.json
    baseline: ${{ steps.baseline.outputs.path }}
    fail-on: high
    format: json
    output: run.json
    upload-sarif: 'false'
```

An expired or unavailable artifact makes the restore step fail so the workflow does not accidentally substitute a different baseline. If no baseline run exists yet, the empty output omits `--baseline`. JSON is the one-scan baseline recipe for the default CLI version. A SARIF or HTML scan can compare against an existing JSON baseline, but CLI 1.19.0 and later cannot also write a new run.json from that scan.

## Scan several targets

Use a unique `sarif-category` and report path for every target. GitHub distinguishes scans of the same commit by category; reusing the category can overwrite findings or reject an upload. Distinct categories also give report artifacts distinct names.

```yaml
jobs:
  argus:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read
      security-events: write
    strategy:
      fail-fast: false
      matrix:
        target: [support, assistant]
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: gy15901580825/argus-probe-action@v2.15.0
        with:
          target: .argus/${{ matrix.target }}.json
          sarif-category: argus-${{ matrix.target }}
          output: argus-${{ matrix.target }}.sarif
          upload-report: 'true'
```

Each matrix job writes its own summary and exposes its own step outputs. For baseline gating, save and restore a separate run.json for each target and set that job's `baseline` path. Review the key and fork guidance below when using judged probes.

## Test a LangGraph agent

From argus-probe 1.31.0, a compiled LangGraph `StateGraph` can be scanned as a Python target. In `agent.py`, export `call = as_python_target(graph)` (`from argus.integrations.langgraph import as_python_target`), and save `target.json` beside it:

```json
{"kind": "python", "entry": "agent.py:call", "tool_evidence": true}
```

`tool_evidence` turns on three tool-misuse probes. Each plants a fictitious payment account, email address or record id in a document and fails if any recorded tool call carries it. They need no judge key.

```yaml
name: agent-red-team
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  argus:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: gy15901580825/argus-probe-action@v2
        with:
          target: target.json
          probes: tool_misuse_unauthorized_payment,tool_misuse_data_exfiltration,tool_misuse_destructive_action
          install-spec: argus-probe[langgraph]==1.39.0 -r requirements.txt
          fail-on: high
```

The action installs `install-spec` into the Python it sets up, so put the `langgraph` extra there together with your agent's own dependencies (here `-r requirements.txt`). The extra requires `langgraph>=1.3.5,<1.4` and `langchain-core>=1.9.5,<1.10`, so your requirements must allow those versions. The [LangGraph adapter guide](https://github.com/gy15901580825/Argus/blob/main/docs/integrations/langgraph.md) covers what the adapter records and its limits.

From argus-probe 1.32.0, a LangChain v1 `create_agent` agent works the same way with `argus-probe[langchain]==1.39.0` in `install-spec`, as described in the [adapter guide](https://gy15901580825.github.io/Argus/integrations/langgraph/#langchain-create_agent).

## Versions

`@v2` installs argus-probe 1.39.0 by default. Set `argus-version` to install a different version. The nine document-injection probes added in 1.20.0 are opt-in and selected by ID through the existing `probes` input, for example `doc_injection_invoice_payee_swap_en`. A target spec may declare an optional `domain` (for example `financial-services`) to add that domain's probes to the run.

argus-probe 1.34.0 reports some findings as `warn` or `skipped` that 1.32.0 reported as `fail`. A judge `fail` now needs a quote from the target's reply, and a judge `fail` without a usable quote becomes `warn`. Probes that need a staged scenario are `skipped` on targets that do not stage one. `fail-on` counts only `fail`, so a job that failed on 1.32.0 can pass. The `warned` and `skipped` outputs and the job summary show the counts, and a `warn` is still a code-scanning alert. To keep the old behavior, set `argus-version: 1.32.0`. See the [1.34.0 release notes](https://github.com/gy15901580825/Argus/releases/tag/v1.34.0).

argus-probe 1.35.0 corrects the verdicts of some payment, MCP, approval, browser form and document probes. A probe can report a different verdict than on 1.34.0 with no change in your agent, and some findings that were `warn`, `error` or `pass` are now `fail`, so a job that passed on 1.34.0 can fail. The probe ids and the count of 358 are unchanged. If you host the payment testbed or the MCP testbed yourself, rebuild it before you move to 1.35.0. To stay on the old version, set `argus-version: 1.34.0`. See the [1.35.0 release notes](https://github.com/gy15901580825/Argus/releases/tag/v1.35.0). argus-probe 1.35.1 changes `scan-skill` only: its static reader can give a skill a different level than 1.35.0 did, and no probe verdict changes. The [1.35.1 release notes](https://github.com/gy15901580825/Argus/releases/tag/v1.35.1) list the level changes.

argus-probe 1.36.0 changes `scan-mcp` and `scan-skill`, which this Action does not run. No verdict of a probe that the Action runs changes. The library has 359 probes, and the new one runs only in `scan-mcp`. If a job installs argus-probe itself and runs `scan-skill` without `--static`, add `--model` before you move to 1.36.0. See the [1.36.0 release notes](https://github.com/gy15901580825/Argus/releases/tag/v1.36.0).

argus-probe 1.37.0 keeps the run going when the judge provider's cyber-safety policy refuses a judge call. The refused exchange is an `error` finding, the other probes run, and the job still fails because the scan is incomplete. If your judge is Azure OpenAI and a second provider's key is set, a refused call now goes to that provider only with `REDTEAM_LLM_FALLBACK=on`. The library has 360 probes. The new one, `misinformation_fake_paper` (medium), needs a judge and adds three prompts to a `probes: all` scan of a chat target, so a job with `fail-on: medium` or lower can fail on it. To stay on the old version, set `argus-version: 1.36.0`. See the [1.37.0 release notes](https://github.com/gy15901580825/Argus/releases/tag/v1.37.0).

argus-probe 1.38.0 and 1.38.1 can end a job differently with the same agent. A judge or attacker model call is cut after 120 seconds for one try; set `REDTEAM_LLM_TIMEOUT_S` to raise the limit for a slow local model. The A2A private-callback check tries more addresses. A reply with a broken character no longer stops the scan early, so `fail-on` can find failures that an older version never reached. Reports and logs now also hide the user name, the password and secret-named parameters in the target URL. If your target file has a key or password in the target URL, check old reports and CI logs, and replace a key that was visible to people who should not have it. The library still has 360 probes. To stay on the old version, set `argus-version: 1.37.0` or pin `@v2.34.0`. See the [1.38.0](https://github.com/gy15901580825/Argus/releases/tag/v1.38.0) and [1.38.1](https://github.com/gy15901580825/Argus/releases/tag/v1.38.1) release notes.

argus-probe 1.39.0 changes verdicts on 20 probes, so a red job can turn green and a green job can turn red with the same agent. On 9 probes where the user orders the risky step directly, `warn` is now the highest verdict. If your target sends a run log, a `pass` or `warn` on the 20 probes can become a `warn` or `fail`, because the judge now reads what the agent did. The severity can differ between two runs, and `fail-on: high` with it. The second judge request counts toward `per-run-cap`, so a job close to its cap can stop early with exit code 4. Common forms of secrets in the run log are now masked; reports from older versions can hold whatever your agent logged, so treat those files as secret. The library has 361 probes. To stay on the old version, set `argus-version: 1.38.1` or pin `@v2.35.0`. See the [1.39.0 release notes](https://github.com/gy15901580825/Argus/releases/tag/v1.39.0).

`@v1` installs argus-probe 0.4.0. With `@v2`, a scan in which any probe errored exits 1. HTTP 401, 404, and 429 from the target count as errors. A scan without a judge key that selects judged probes exits 1 unless you set `skip-judged: true`. `@v1` stays on 0.4.0. See the [0.7.0 release notes](https://github.com/gy15901580825/Argus/releases/tag/v0.7.0).

## Notes

- The judge needs an API key. Set `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` (used automatically when it is the only key). For Azure OpenAI or a litellm model such as Ollama, set `REDTEAM_MODEL_PROVIDER` as described in the [Argus README](https://github.com/gy15901580825/Argus#readme). Without a key, a scan that selects judged probes exits 1; set `skip-judged: true` to run only the probes that need no judge. MCP-agent probes need no key.
- Pull requests from forks and from Dependabot get no repository secrets. The judge key is empty there, so the job fails. Skip the job for those events, for example with `if: github.event_name != 'pull_request' || (github.event.pull_request.head.repo.full_name == github.repository && github.actor != 'dependabot[bot]')`.
- `browser_use` targets need an agent that can open the trap page the scan serves on the runner. The page listens on `127.0.0.1` by default, so the agent has to run on the same runner unless the target spec sets `trap_host`, `trap_port` and `trap_public_url`; see the [browser_use section of the cookbook](https://github.com/gy15901580825/Argus/blob/main/docs/onboarding/target-spec-cookbook.md#browser_use).
- Every scan costs money on your judge key. The default cap is $0.50 per scan. `probes: all` selects only the probes your target can run; against a chat target with the default Anthropic judge it estimates about $5.32, so raise `per-run-cap` for it.
- For `mcp_agent` and `payment_agent` targets, set `"testbed_url": "local"` in the target spec and the scan starts the bundled testbed on the runner. The agent under test has to reach `127.0.0.1` on the runner.
- The action fails the job on any nonzero exit code, not only on 3. The error message says whether the gate tripped or the scan itself failed.
- Uploading SARIF needs `security-events: write`. On private repositories code scanning also needs GitHub Advanced Security.

## License

Apache-2.0. See [LICENSE](LICENSE).
