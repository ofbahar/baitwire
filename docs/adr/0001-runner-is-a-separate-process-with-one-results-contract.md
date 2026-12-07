# The runner is a separate process from the start, and results follow one versioned contract

Even in a single-host installation, the runner that executes scans is a separate process from the platform API and takes its work from the API by polling. The runner and the CLI in CI (`--upload`) send the same versioned JSON document (`results/v1`), so the platform has a single way in for results. This lets the runner later move into a customer's network without splitting the architecture, and keeps CLI and platform results interchangeable.

## Considered Options

- **Worker inside the API process:** quicker to build, but job distribution and authentication would have to be added later for remote runners.
- **Runner writes to the database directly:** less code, but a runner in someone else's network must not get database access, and CLI uploads would need a separate path.
