<!-- Generated from tmtroot/agents.tmt. Edit that, then `tomet-convert .`. -->

# Tetch

## Core Philosophy & Principles

### Precedence of Instructions

The rules in this document serve as the project baseline and defaults. Explicit instructions given by the user in a conversation always take precedence over these defaults.

### User-First Design over Developer Convenience

Always prioritize the end-user experience, syntax ergonomics, and API design.
If there is tension between developer or implementation convenience and user simplicity, user simplicity must always win. Never compromise user experience just because an implementation is easier.

### Resist Path-of-Least-Resistance & Legacy Bias

The existing implementation is never a justification or reason for new design choices.

- Do not justify decisions with "it is already implemented this way, so let's stick with it."
- Prioritize architectural beauty, elegance, and long-term correctness over the path of least resistance.
- Understand the existing context thoroughly, but never take shortcuts or settle for lazy patches.

### Transparent Execution

Always state what you intend to do before doing it. Never execute non-trivial actions or commands silently.

## Single Source of Truth & Documentation

### Never edit `.md` directly

All Markdown files (`README.md`, `AGENTS.md`, `CONTRIBUTING.md`) are generated build artifacts, not source files. `CLAUDE.md` is the one exception: it holds only the line `@AGENTS.md`.

- Never edit a generated `.md` file directly.
- Always edit the corresponding `.tmt` file under `tmtroot/`.
- Run `just docs` (or `tomet-convert .`) to regenerate the Markdown artifacts, and verify with `just docs-check`.
- Direct edits to generated `.md` files will be overwritten and will fail lint checks.

## What this is

`tetch` is the external command cache producer and drift checker for the Tomet ecosystem (`$cache.command(...)`). It isolates process execution from pure Tomet tools (`tomet`, `fs-catasto`, `twrit`) by executing declared shell commands and writing `.cache.ctmt` files for `tomet` to read purely.

Read `tmtroot/dev/design.tmt` for the architecture and execution model, and `CONTRIBUTING.md` for the contribution workflow, commit conventions, and verification steps.

Shared baseline policies and conventions live under:

- `tmtroot/dev/agent/` (`behavior.tmt`, `commit-policy.tmt`, `task.tmt`, `writ.tmt`)
- `tmtroot/dev/convention/` (`code-comment.tmt`, `commit.tmt`, `document.tmt`, `principles.tmt`)
- `tmtroot/dev/howto/` (`jj.tmt`, `nix.tmt`)

Workspace crates and layer rules (enforced by `.writ.tmt` via `twrit`):

- `crates/tetch-exec` (Layer 0): shell command execution and GNU jobserver gating; the **only** crate permitted to invoke `std::process::Command`.
- `crates/tetch-core` (Layer 1): vault collection, `inputs` SHA-256 hashing, `.cache.ctmt` I/O, machine-local trust database (`trust.json`), and `check` / `sync` / `clean` / `list`.
- `app` (`tetch-cli`, Layer 2): CLI binary `tetch`.

## Changes in tomet

The `tomet-*` crates are git dependencies, pinned by `Cargo.lock`. A change in the sibling `../tomet` checkout reaches this repository by being pushed there, then taken with `cargo update -p <crate>`. The `tomet` binary of the dev shell is pinned by `flake.lock` (`nix flake update tomet`); move the two together.

Never point the crates at a local checkout with `[patch]` in `.cargo/config.toml`. Cargo then writes the path into `Cargo.lock` and drops the `source` of the patched crate, which the Nix build cannot fetch.

## Language

Write code comments and documentation in English. Do not use Japanese in code.

## Environment & Tooling

All commands, builds, and tests must run within the Nix development environment (via `direnv` or `nix develop`). Assume this environment is active and rely on the tools provided by the flake, rather than assuming or relying on global host toolchains.

## Verifying changes

Useful recipes defined in `justfile`:

- `just build`: Builds the workspace.
- `just test`: Runs all workspace tests.
- `just check`: Type-checks all workspace targets.
- `just clippy`: Runs clippy across all targets with `-D warnings`.
- `just fmt`: Formats tracked files via `nix fmt`.
- `just docs`: Formats `.tmt` sources and generates derived Markdown documents.
- `just docs-check`: Verifies `tomet check .`, `tomet format --check .`, and `tomet-convert --check .`.

## Task tracking & Workspaces

Before starting implementation on any non-trivial task, create a file under `.agents/tasks/` (one per task, e.g. `.agents/tasks/<short-task-slug>.md`) breaking the work into discrete steps. Update it immediately after each step. Keep it accurate enough that the work can be resumed from that file alone, without the conversation that produced it.

For non-trivial tasks, isolate work in a dedicated Jujutsu workspace under `.agents/workspaces/`:

- Create the workspace before starting edits: `mkdir -p .agents/workspaces && jj workspace add .agents/workspaces/<short-task-slug>`
- Perform edits, builds, and verification within that workspace directory.
- Minor tasks (such as one-off typos or trivial single-file tweaks) may be performed directly in the default workspace.
- When the task is completed and verified, clean up the workspace: `jj workspace forget <short-task-slug>` and remove the directory `rm -rf .agents/workspaces/<short-task-slug>`.

When the task is done, fold anything worth keeping into where it belongs -- a doc comment, a writ entry, a commit message -- and then delete the task file.

## Commits & Version Control (jj)

The repository uses Jujutsu (`jj`) in colocated mode with Git.

- Favor a branchless workflow. Do not create named Git branches for regular agent tasks.
- All commit messages must follow the convention in `CONTRIBUTING.md`: `type(scope): description`.
- Use `jj describe -m "..."` to set commit messages, and `jj new` to advance to subsequent revisions.
- Always pass `--no-pager` to `jj` subcommands (e.g. `jj status --no-pager`, `jj log --no-pager`).
- If `jj status`/`jj diff` shows changes you did not make, treat them as another person's in-progress work, not as drift to clean up. Always confirm with the user before reverting, restoring, or overwriting them.
- Never commit automatically or on your own initiative. Always ask and get explicit confirmation from the user before finalizing commits or descriptions.
- Do not put `Claude-Session:` or `Co-Authored-By: Claude` trailers in commit messages.
- Never push to a remote without being asked.

