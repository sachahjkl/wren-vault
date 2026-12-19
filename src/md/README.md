# Wren Vault

Wren starts a separate helper and talks to it through framed messages. This keeps the SDK and its
dependencies outside the browser. The browser pins the published artifact, so a change to the
build environment needs a new signed release even if the protocol stays the same.

## File Index

This overview holds the current design.
