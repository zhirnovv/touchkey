# touchkey

Run `make install` to install to ~/.local/bin/touchkey.

Register secrets using `~/.local/bin/touchkey register <SECRET>`.

Retrieve secrets using `~/.local/bin/touchkey get <SECRET>`, in a pipe to where the secret is required.

## Recommended Use

- Keep the original secret somewhere secure.

- Device-bound key representation and encrypted password live in ~/.local/share/touchkey. Treat that directory as sensitive.

- Approve only prompts you initiated. Any process with access to the record can request a biometric operation.
