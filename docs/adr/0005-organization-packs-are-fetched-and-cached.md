# Organization attack packs come from the platform and are cached by the CLI

While target configuration stays in the team's repository (see 0004), attack packs specific to an organization are written in the platform's editor, and every published version is immutable. The CLI in CI fetches a published version and keeps a local copy; when the platform cannot be reached it scans with the last copy fetched. A security team can then hand the same packs to every application team, and the cache keeps CI independent of platform outages. YAML packs in a repository (`-p`) keep working.

## Considered Options

- **Export from the editor into each repository:** CI would stay fully independent, but copies of the same pack in many repositories would drift apart.
- **Repository packs only:** the simplest option, but central pack management was a requirement.
