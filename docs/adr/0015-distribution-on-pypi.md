# The engine is distributed on PyPI, with a container image for the runner

The engine and CLI are published to PyPI as `baitwire` (`pip install baitwire`). A public container image built from the same release runs the runner (`baitwire runner`), for hosts where installing Python is not convenient. Releases are git tags; CI builds the package and the image from the tag.

## Considered Options

- **Container image only:** the cleanest way to ship a closed tool, but for an open-source CLI that runs in CI, `pip install` is the expected and simplest path.
