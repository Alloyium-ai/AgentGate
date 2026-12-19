# Contributing to AgentGate Community

Discuss substantial changes in a repository issue. Submit a focused pull request with a clear problem, change and test result.

Contribute only work that you own or have permission to submit under the applicable file license.
First-party user-space contributions use Apache-2.0. BPF contributions use GPL-2.0-only. Documentation contributions use CC-BY-4.0.
Apache contributions follow section 5 of LICENSE unless you state otherwise and the maintainers accept that separate arrangement.
A contribution does not assign your copyright or change the license of upstream material.

Preserve copyright, patent, trademark and supplier notices. Identify external copied or generated source and its original license.
Update COMPONENT-LICENSES.json when you add a source file. Update the dependency evidence when you change a pinned dependency.
Keep dependency checksum and license changes reviewable. The build rejects missing evidence or changed supplier notice bytes.

Use the Docker build and source checks in docs/DEVELOPMENT.md. Include the exact checks and remaining limits in your pull request.
Run kernel experiments only in an owned disposable VM. Keep credentials, private configuration and real workload evidence out of commits.
No source change can claim production qualification without its required current-target behavior evidence.

## Choose the checks for your change

Start with [the local lab](README.md#try-a-policy-locally) or [development guide](docs/DEVELOPMENT.md). Run the affected tests in [the component table](AGENTS.md#find-the-owner-of-a-change). For a UI change, include a screenshot using synthetic data and check keyboard and narrow-screen behavior. For an API change, update the CLI, UI, examples and relevant deny cases together. Report sensitive issues [privately](SECURITY.md).

## Refresh the inventory

For first-party edits with unchanged dependencies, stage the intended changes first. Add or remove matching entries in `COMPONENT-LICENSES.json` and stage that file too. Use the existing entries for the same kind of file as a guide.

```sh
git diff --cached --stat
make refresh-inventory
git add SOURCE-MANIFEST.json SBOM.cdx.json
make verify
git diff --cached --check
git diff --cached --stat
```

The refresh reads working files and refuses unstaged tracked edits. It checks the Git index against the declared inventory, rebuilds the source identifier, and updates the CycloneDX application references. Review the diff before committing. Untracked files are excluded. Run this sequence again after changing any staged bytes.

Changes to pinned dependencies, preserved sources or supplier terms require a separate review. Keep the old evidence until replacement [build records](docs/DEVELOPMENT.md#dependency-records) are available. Never relabel a previous inventory to represent new dependencies.
