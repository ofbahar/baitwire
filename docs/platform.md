# Using the CLI with a Baitwire platform

The Baitwire platform is a separate, commercial product that keeps scan history, compares each scan with a baseline kept on the server, runs scheduled scans and hosts an organization's own attack packs. The CLI talks to it in three ways, all optional. Everything else in the CLI works without it.

## Uploading to a Baitwire platform

With `--upload`, the scan is sent to a Baitwire platform, which stores it, compares it with the target's baseline (a pinned scan, or else the previous one) and sends the comparison back. The gate then works as with `--baseline`, but CI no longer has to keep a baseline file.

```bash
export BAITWIRE_TOKEN=bw_ci_...   # a project CI token with the scan:upload scope; from your CI secrets
baitwire run -t target.yaml --upload https://baitwire.example.com --fail-on high -f json,sarif
```

- The token is read only from `BAITWIRE_TOKEN`, so it stays out of shell history and process lists.
- The target config needs an `id`; the platform matches scans by it. `--upload`, the token and the `id` are checked before the scan starts.
- Plain `http` is accepted only for `localhost`.
- If the platform cannot be reached (network error, timeout, 5xx after three attempts), the scan still writes its reports and gates locally: against `--baseline` if given, otherwise on every finding. If the platform refuses the upload (bad token, missing scope, invalid document, unknown target), the run exits with code 2.
- Uploading the same results again (a retried job) does not create a second scan.

## Organization packs from the platform

Packs written on the platform's pack editor run with `--pack`. A version is fetched once and cached (`~/.cache/baitwire/packs`); when the platform cannot be reached, the cached copy is used: a pinned version, or the last one fetched as latest, with a warning.

```bash
export BAITWIRE_TOKEN=bw_ci_...   # with the packs:read scope
baitwire run -t target.yaml --pack acme-support --pack acme-agents@3 --upload https://baitwire.example.com
baitwire run -t target.yaml --pack acme-support --platform https://baitwire.example.com   # without uploading
```

Platform packs run next to the built-in attacks (or next to `-p` packs). Pin a version (`@3`) for repeatable CI runs; an attack whose content changes between versions is not compared with earlier results.

## Runner (scans started from the platform)

For scans started from the platform (and, later, scheduled ones), `baitwire runner` takes jobs from it. It runs next to the application, opens only outgoing HTTPS connections and needs no inbound port:

```bash
baitwire runner --url https://baitwire.example.com --registration-token bw_rr_...   # first start
baitwire runner --url https://baitwire.example.com                                    # later starts
```

As a container, keep the runner's token in a volume:

```bash
docker run -d --restart unless-stopped --name baitwire-runner -v baitwire-runner:/data \
  ghcr.io/ofbahar/baitwire runner --url https://baitwire.example.com --registration-token bw_rr_...
```

The registration token is only needed the first time; after that the token in the volume is used.

- The registration token comes from the platform's Runners page and works once. The runner keeps its own token in `~/.config/baitwire/runner.json` (mode 0600; `--state-file` to move it) and rotates it daily.
- A job carries the target config kept on the platform and the values of the secrets it references. They stay in memory for that scan only; the runner writes no reports and logs no secrets.
- A connection test on the platform's target page goes through a runner too: the runner sends the target one harmless message with the platform's config and reports what came back (baitwire 0.5.0 or newer).
- The platform can cancel a running scan; partial results are still sent. If the runner stops, the platform marks its job failed after two minutes.

