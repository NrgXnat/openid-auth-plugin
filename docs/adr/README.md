# Architecture decisions

This folder records design decisions about the plugin: what was decided, why, and which alternatives were turned down.
Read the ADR that covers a feature before changing how that feature behaves.

**When to write one.** Write an ADR when a change settles a decision worth recording rather than rediscovering. For example, a change that:
- sets behaviour sites rely on (what a setting means, a security boundary, what happens on failure);
- chooses between alternatives someone will later ask "why not …?" about.

Bug fixes, refactoring and anything the README fully explains don't need one.

**How.** Copy [template.md](template.md) to `NNNN-short-title.md`, taking the next number. An ADR can go in the pull request that implements it, or in its own pull request ahead of the code.

**Status.**
- **Proposed** while under review.
- **Accepted** when merged, and when its implementing pull request has merged.
- **Superseded by ADR NNNN** when a later ADR replaces it.

A later decision gets a new ADR rather than a rewrite of the old one. The old ADR's status line points to it.

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-role-sync-and-role-claim.md) | Sync XNAT site roles from token claims | Proposed |
