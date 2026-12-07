# The runner takes jobs over HTTPS long polling

The runner keeps `GET /api/v1/runner/jobs/next` open; it returns a job as soon as there is one, or an empty answer after about 30 seconds, and the runner asks again. During a scan the runner reports progress with heartbeats and sends the result as `results/v1`. Connections always go out from the runner, so they pass corporate proxies and firewalls, and the server needs no extra component such as a message queue.

## Considered Options

- **WebSocket:** real-time and two-way, but can break behind corporate proxies, and connection handling is more complex.
- **Short-interval polling:** the simplest option, but wasteful, and jobs start later.
