# tocsin

Posts a digest of security news to a Slack channel: exploited vulnerabilities, advisories for the software that you use, and articles from security news sites.

The bot is Python with the standard library only. It runs as a container on a schedule, for example a Kubernetes CronJob.

## The digest

The digest is one Slack message with three sections:

- **Exploited vulnerabilities.** Vulnerabilities that attackers use now.
- **Advisories for our stack.** Advisories that match a keyword for a component that we use.
- **News.** Articles from security news sites.

Each item is one line:

```
• 🔴 critical 9.8  CVE-2026-1234: Example Server remote code execution · CISA KEV
• 🟠 high 8.7  Red Hat Advanced Cluster Management for Kubernetes · NCSC-FI · kubernetes
```

- Before the title: the severity and the CVSS score.
- The title is a link.
- After the title: the source, and the keyword that the item matched.

If a source gave an error, the last line of the digest names it.

`config.toml` is an example of the sources and the keywords of each section. Make your own file with the keywords for your software and give it to the bot with `--config`.

## Severity

| Severity | CVSS score |
| --- | --- |
| critical | 9.0 to 10.0 |
| high | 7.0 to 8.9 |
| medium | 4.0 to 6.9 |
| low | 0.1 to 3.9 |
| no score yet | The item has a CVE id, but the CVE record and the NVD have no score. The item can be severe. |
| (none) | The item has no CVE id, for example a news article. |

- A GitHub advisory and an ENISA entry have a severity from the source.
- For other items, the bot finds a CVE id in the link or the title and reads the CVSS score from the [CVE record](https://www.cve.org/). If the record has more than one score, the bot uses the highest.
- If the record has no score, the bot reads the [NVD](https://nvd.nist.gov/) entry of the CVE. The NVD permits 5 requests in 30 seconds. If a run has more items with no score, the others stay "no score yet" until a later run.

### EPSS

[EPSS](https://www.first.org/epss/) is the probability that attackers use a CVE in the next 30 days. With `epss = true` in `[digest]`, the bot reads the value of each item with a CVE id, with one request for each run. A value of 10% or more shows after the title:

```
• 🟠 high 8.1  CVE-2026-1234: Example Server remote code execution · CISA KEV · EPSS 42%
```

- The value does not change the sequence of the items or the alert rule.
- If EPSS gives an error, the digest shows the items without the value and names EPSS in its last line.

## Selection

1. An item is a candidate for 3 days after its date. An entry with no date is not a candidate.
2. A section with keywords keeps only the items with a keyword in the title or the summary. The match ignores case and uses whole words.
   A section with `packages` uses the package names for GitHub advisories, see [Packages](#packages).
3. If two sources of a section have the same CVE, the digest shows it one time.
4. The section sorts its candidates: the most severe first, then the newest first. "no score yet" comes after high.
5. The section shows the first `top_n` candidates. The others wait for the next run.
6. An item goes into the first section that has it.

The bot records the posted items in `history.json`. It does not post an item twice. It removes entries older than 30 days.

## How it runs

Run the bot on a schedule, for example each 15 minutes. Each run reads the sources. Then:

- If a digest time passed after the last digest, the run posts the digest with all new items.
- If not, the run posts an alert with only the new alert items. The other items wait for the digest.
- If there is nothing to post, it posts nothing.

## Alerts

| Key | Where | Function |
| --- | --- | --- |
| `times` | `[digest]` | The digest times in UTC, for example `["06:00", "14:00"]`. Without this key, each run posts a digest and there are no alerts. |
| `weekdays` | `[digest]` | The digest days. 1 is Monday, 7 is Sunday. The default is all days. |
| `alert_title` | `[digest]` | The title of an alert message. The default is `Security alert`. |
| `alert` | `[[section]]` | `"all"`: each item of the section is an alert. `"critical"`: only the items with the severity critical. Without this key, the section has no alerts. |

- Alerts post at each run, also on a day that is not a digest day.
- An item with "no score yet" is not an alert for `"critical"`.
- An item that was an alert does not come again in the digest.
- An alert does not name the sources that gave an error. The digest does.
- `history.json` records the time of the last digest. If the bot did not run at a digest time, the next run posts the digest.

## Container

Each release has an image for amd64 and arm64: `ghcr.io/jpaiv/tocsin:<version>`. From release 1.0.0 the image is built on [distroless](https://github.com/GoogleContainerTools/distroless) Python: it has Python and its libraries, and no shell or package manager. The release workflow signs the image with cosign (keyless). To check the signature:

```bash
cosign verify ghcr.io/jpaiv/tocsin:<version> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/JPaiv/tocsin/\.github/workflows/release\.yaml@refs/(heads/main|tags/v.*)$'
```

The releases to 1.0.0 have the tag in the signature identity (`@refs/tags/v<version>`). Later releases have `@refs/heads/main`, because the release workflow runs on `main`.

To build the image from the source:

```bash
docker build -t tocsin .
docker run --rm tocsin --dry-run
docker run --rm \
  -e SLACK_WEBHOOK_URL=https://hooks.slack.com/services/... \
  -v "$PWD/my-config.toml:/config/config.toml:ro" \
  -v tocsin-data:/data \
  tocsin --config /config/config.toml --history /data/history.json
```

- `history.json` must be on storage that stays between runs. Without it, the bot posts the items of the last 3 days again, and each first run posts a digest.
- Do not let two runs use the same `history.json` at the same time.
- The bot writes `history.json` through a temporary file in the same directory. A run that stops during the write does not damage the file.
- The container runs as user 65532 and needs no write access outside the directory of `history.json`.
- The image has no shell. `docker exec ... sh` and `kubectl exec ... sh` do not work. To read or copy `history.json`, start a different image with the same volume.
- The entrypoint is `/usr/bin/python3 -m tocsin`. Give only the arguments of the bot.

[`examples/kubernetes`](examples/kubernetes) has manifests for a Kubernetes CronJob that runs each 15 minutes, with storage for `history.json` and an alert rule for a bot that does not run.

## Packages

A keyword reads text, so it can match a different product with the same name. A GitHub advisory names its packages as data. With `packages`, the bot compares them exactly:

```toml
packages = { pip = ["fastapi", "requests"], go = ["github.com/example/server"] }
```

- The keys are the ecosystem names of `github_ecosystems`.
- For an advisory with a package of an ecosystem in the table, only the lists decide. The keywords do not.
- The name must be the same. The case does not matter. `requests` does not match `requests-oauthlib`.
- A path also matches the paths below it: `github.com/example/server` matches `github.com/example/server/v2`.
- An advisory of an ecosystem that is not in the table uses the keywords, as do all sources that give only text (feeds, the exploited catalogues, repository advisories).
- The digest shows the package after the title, for example `pip fastapi`.

## Source errors

- If a source gives an error, the digest shows the items of the other sources. Its last line names the source: `no response` for a network error, `unexpected data` for a format that the bot does not know.
- If a source fails and there are no new items, the bot posts nothing. The log has the error.
- The run ends with exit code 1 only if all sources fail.
- With `source_alert_hours = 24` in `[digest]`, the bot posts one message when a source gave no data for 24 hours, and one message when the source gives data again. `history.json` records when each failure started.

A quiet channel can mean "no news" or "the bot does not run". The bot cannot report that it does not run. Monitor the schedule, for example the last successful time of the Kubernetes CronJob.

## Configuration

All settings are in `config.toml`. Each `[[section]]` table is one section of the digest. The bot checks the file before the first request and stops if a key is unknown or has the wrong type.

| Key | Type | Source |
| --- | --- | --- |
| `kev` | `true` | The [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalogue |
| `euvd` | `true` | The exploited vulnerabilities of the [ENISA EU Vulnerability Database](https://euvd.enisa.europa.eu/) |
| `github_ecosystems` | list of names | Reviewed advisories of the [GitHub Advisory Database](https://github.com/advisories) for a package ecosystem, for example `go` or `pip` |
| `github_repos` | list of `owner/name` | The security advisories of a GitHub repository. Use it for a project that is not in a package ecosystem. |
| `osv_packages` | list of `{ ecosystem, name }` | The advisories of a package in [OSV](https://osv.dev) |
| `json_feeds` | list of `{ name, url }` | A feed in the JSON Feed format |
| `feeds` | list of `{ name, url }` | An RSS or Atom feed. With `match_title_only = true`, the keyword match reads only the title, not the summary. |

The digest shows the `name` of a feed after each of its items.

The Slack target is an [incoming webhook](https://api.slack.com/messaging/webhooks) URL. The webhook sets the channel. Give the URL to the bot in the environment variable `SLACK_WEBHOOK_URL`. The URL is a secret.

`GITHUB_TOKEN` is optional. Without it, the GitHub API permits 60 requests each hour from one address. The token needs no permissions.

## Source data

The bot does not control its sources. Thus:

- It opens HTTPS URLs only. It refuses a redirect to a URL that is not HTTPS.
- It refuses a response larger than 32 MB.
- It refuses a feed that declares XML entities.
- It skips an entry with an unexpected shape.
- It sends the GitHub token to `api.github.com` only.

## Run locally

Use Python 3.11 or newer. The bot needs no third-party packages.

```bash
python -m tocsin --dry-run        # print the digest, post nothing, save nothing
# A real local run writes history.json in this directory. Git ignores the file.
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/... python -m tocsin
python -m pytest                        # unit tests, no network
python -m mypy tocsin tests       # type check
```

## Layout

```
├── Dockerfile
├── config.toml           # example: sections, sources, keywords
├── tocsin/
│   ├── __main__.py       # entry point: collect, select, post
│   ├── config.py         # check of config.toml
│   ├── kev.py            # source: CISA Known Exploited Vulnerabilities
│   ├── euvd.py           # source: ENISA EUVD
│   ├── github.py         # source: GitHub advisories
│   ├── osv.py            # source: OSV
│   ├── jsonfeed.py       # source: JSON Feed
│   ├── rss.py            # source: RSS and Atom feeds
│   ├── cve.py            # CVSS score of a CVE
│   ├── epss.py           # EPSS probability of a CVE
│   ├── slack.py          # message format and webhook post
│   ├── history.py        # history.json
│   ├── health.py         # sources with a long failure
│   ├── schedule.py       # digest times
│   ├── web.py            # HTTPS requests
│   ├── text.py           # titles, dates, keyword match
│   ├── packages.py       # package match
│   └── model.py          # Item and Section records
└── tests/
```

## Release

[release-please](https://github.com/googleapis/release-please) makes the releases from the commit messages on `main`.

- Write the title of each pull request as a [Conventional Commit](https://www.conventionalcommits.org/): `fix:` gives a patch release, `feat:` a minor release, and `feat!:` or a `BREAKING CHANGE:` footer a major release. `docs:`, `ci:`, `test:` and `chore:` give no release.
- After a `fix` or `feat` commit, the workflow `release.yaml` opens a release pull request, or updates the open one. It sets `version` in `pyproject.toml` and writes `CHANGELOG.md`.
- To release, merge the release pull request. The workflow makes the tag `v<version>` and the GitHub release, then it builds, pushes and signs the image.

Do not change `version` in `pyproject.toml` or push a version tag by hand.

The repository setting "Allow GitHub Actions to create and approve pull requests" must be on (Settings, Actions, General). The CI workflow does not start on the release pull request by itself, because the pull request comes from a workflow token. To start it, close and open the pull request again.

## Licence

Apache-2.0. See `LICENSE`.

## Check local versions

Keep a private inventory outside the repository. Copy the first fixed version
for each major branch from the vendor advisory. Use numeric x.y.z versions
only. This example uses fictional data.

```toml
[[advisory]]
cve = "CVE-2026-1234"
fixes = { 7 = "7.10.02", 8 = "8.0.5" }
versions = { "pool A" = "7.9.99", "pool B" = "8.0.5" }
```

Run `python -m tocsin --check-inventory /private/inventory.toml` offline.
It checks every entry, including older advisories. Exit code 0 means all
versions meet their branch minimum, 1 means invalid input and 2 means at
least one version is below the fix or has no listed fix.

Use `--inventory /private/inventory.toml --dry-run` to preview the digest.
With `--inventory`, Slack receives target names, versions and results for
CVEs in the selected item IDs or titles. Existing filters, alerts and history
still apply. A version change alone does not trigger a new alert.

Maintain both the versions and fixes yourself. Tocsin does not inspect hosts
or determine whether a vendor backported a fix.
