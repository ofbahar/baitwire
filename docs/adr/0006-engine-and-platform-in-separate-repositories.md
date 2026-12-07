# The engine and CLI live in their own repository, apart from the platform

The scanning engine and CLI (`baitwire`) are open source under Apache-2.0; the Baitwire platform is a separate, commercial product. The platform is developed in its own repository and uses the engine as a versioned package. The boundary between the two is the engine's public interface and the `results/v1` schema.

## Considered Options

- **Monorepo:** changes across both would be easier, but opening the CLI would have meant separating commercial code from the history.
