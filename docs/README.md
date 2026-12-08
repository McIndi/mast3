# For the people who change MAST

The documentation of MAST is its guides, in
[`mast/_home/contrib/templates`](../mast/_home/contrib/templates). A
running MAST serves them under **Docs**. This folder has only what the
development of MAST needs:

| Document | What it is |
|---|---|
| [manual-tests.md](manual-tests.md) | Tests by hand, with two DataPower appliances |
| [design/mast-4.0.md](design/mast-4.0.md) | The design of 4.0: the core, the plugins, the permissions, the import from 3.x |
| [design/mast-4.0-crypto.md](design/mast-4.0-crypto.md) | The crypto framework in core |
| [design/mast-4.x-linux.md](design/mast-4.x-linux.md) | The Linux plugin: the root helper, the changes and the host index |
| [design/mast-4.1.md](design/mast-4.1.md) | The audit trail and the tools to write a plugin (in 4.0.0) |
| [design/mast-sso.md](design/mast-sso.md) | Single sign-on |
| [design/mast-4.x-planning.md](design/mast-4.x-planning.md) | The releases, their order and the reasons |

The design documents record what was decided and why, at their date. They
are not updated when the code changes later: the guides say how MAST works
now.
