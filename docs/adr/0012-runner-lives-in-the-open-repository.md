# The runner lives in the open-source repository with the engine

The runner, which runs inside a customer's network and takes jobs from the platform, is a command of the engine package (`baitwire runner`) and is developed in this repository. Organizations can read the code of everything they install in their own network. The protocol between runner and platform is an open contract, like `results/v1`.

## Considered Options

- **Runner in the platform repository:** full control over the protocol, but it would mean asking customers to install a closed-source agent in their network.
