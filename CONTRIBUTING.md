# Contributing

Start with the [architecture](docs/architecture.md) to find the code for
the behavior you want to change. Run the [tests](TESTING.md) from the
repository root.

For a bug fix, include a small example that reproduces the problem and a
test that catches it. For a new workload, describe what happens inside
the timer and how to check the result independently. Update the CLI
guide or [file formats](schemas/README.md) when their behavior changes.

Include the commands you ran and any checks you could not run. Keep local
builds, captures and machine-specific paths out of the change.
