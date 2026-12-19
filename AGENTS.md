# Wren Vault

Read [src/md/README.md](src/md/README.md) first. Run `cargo test --locked` in the Nix development shell.
Keep the pipe protocol in sync with Wren. Use the release commands in the README.

## Changelog

Add one fragment per visible change in the same commit. Follow [changelog.d/README.md](changelog.d/README.md).
Let `wrentool vault prepare` assemble CHANGELOG.md. Never edit it by hand.

## Roadmap

Keep ROADMAP.md in plain Markdown with Now, Next and Later lists, then an optional Maybe list.
Start each item with a bold summary. Explain the user benefit and link the design. Omit dates.
Remove completed work with its changelog fragment. Record shared plans in Trame.

## Intent

Follow https://srcmd.org. Update the design in src/md before changing code or tests.
Index each file in src/md/README.md. Record decisions and rejected alternatives. Keep instructions in the README.
