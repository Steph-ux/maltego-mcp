# maltego-mcp Project Rules

- Keep strict TypeScript cleanly passing `npx tsc --noEmit` (`noImplicitAny`, `noUncheckedIndexedAccess`, zero `any` in `src/`).
- Preserve XML XXE/DOCTYPE/control-char guards in `src/utils/xml.ts`, zip-slip/zip-bomb guards in `src/utils/zip.ts`, symlink-safe `assertSafePath` confinement, and `<= 4 MiB` transport bounding in `src/index.ts`.
- Keep generated `.mtgx`/GraphML IDs strictly base-36 (`^[0-9a-z]{1,12}$`, no hyphens) and never expose secrets or `MaltegoID.*`/`Certificates/` files.
- Keep `README.md` 100% English, emoji-free, and synchronized with all 31 registered tools and environment variables.
- Verify changes with `rm -rf dist && npm test && npx tsc --noEmit`.
