# Wren Vault

Wren starts a separate helper and talks to it through framed messages. This keeps the SDK and its
dependencies outside the browser. The browser pins the published artifact, so a change to the
build environment needs a new signed release even if the protocol stays the same.

Linux distribution builds use a separate target even on an amd64 Linux host.
Host build scripts need the host loader. The helper uses Debian 10 startup
objects, libc and D-Bus development files together. Linking with host libraries
can require newer symbol versions even when the SDK source stays unchanged.
Run the finished helper with the target loader before signing the artifact.

Debian packages assume installation at the filesystem root. Resolve their
absolute library links inside the target tree. Otherwise GCC's libgcc_s.so.1
link selects the runner's library on Ubuntu but stays dangling on NixOS.

Pin the Wren revision used to build wrentool. Both the release check and the
signing job need the same manifest format, even if Wren changes between jobs.

The SDK requires HTTPS in release builds. The test suite uses local HTTP
servers, so Nix runs it with debug assertions, as in the release workflow.
The installed helper still uses the release profile.

## File Index

This overview holds the current design.
