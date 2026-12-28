# Third-party notices for the embedded web UI

The Peergent web UI (`web/`) is built with Vite and embedded into the
`peergent-web` crate as static assets. It uses only the open-source packages
pinned in `web/bun.lock`; it loads no remote scripts, fonts, analytics, or
network resources at runtime. Full license texts ship inside each package in
`node_modules/` (restored from `bun.lock`).

## Design reference

The visual direction is inspired by the public Polar dashboard
(`polarsource/polar`, Apache-2.0): layout density, neutral light/dark token
relationships, and calm panel structure. No Polar source code, brand assets,
logos, commercial fonts, Next.js code, or private packages are copied or
bundled. All components here are independent shadcn-style wrappers around
Radix UI primitives.

## Bundled runtime libraries (in `web/dist`)

| Package | Version | License |
| --- | --- | --- |
| React / React DOM | 19.3.1 | MIT |
| React Router DOM | 7.18.8 | MIT |
| TanStack Query (`@tanstack/react-query`) | 5.109.0 | MIT |
| Radix UI primitives (`@radix-ui/react-alert-dialog`, `react-checkbox`, `react-dialog`, `react-separator`, `react-slot`, `react-tabs`, `react-tooltip`) | 1.2.x–1.5.x | MIT |
| Lucide React icons | 0.548.0 | ISC |
| `qrcode` | 1.5.4 | MIT |
| `clsx` | 2.1.1 | MIT |
| `tailwind-merge` | 3.7.3 | MIT |
| `class-variance-authority` | 0.7.1 | Apache-2.0 |
| `@fontsource-variable/inter` (Inter font files) | 6.0.1 | OFL-1.1 |
| `@fontsource/ibm-plex-mono` (IBM Plex Mono font files) | 6.0.1 | OFL-1.1 |
| `@fontsource/ibm-plex-serif` (IBM Plex Serif font files) | 6.0.1 | OFL-1.1 |

Transitive runtime dependencies of the packages above (for example
`react-remove-scroll`, `react-remove-scroll-bar`, `react-style-singleton`,
`use-callback-ref`, `use-sidecar`, `aria-hidden`, `@floating-ui/*`,
`@radix-ui/*` internals, `tslib`, `scheduler`, `cookie`, `set-cookie-parser`,
`dijkstrajs`, `encode-utf8`, `pngjs`, `yargs`, `@fontsource` CSS helpers) are
bundled as required by their parents and remain under their respective MIT,
ISC, BSD-2-Clause, or Apache-2.0 licenses as recorded in `web/bun.lock` and each
package's `LICENSE` file.

The Inter and IBM Plex font families are self-hosted via `@fontsource` packages;
their SIL Open Font License 1.1 texts are in each package's `LICENSE` file.

## Build, test, and verification tooling (not bundled)

| Package | License |
| --- | --- |
| Vite, `@vitejs/plugin-react` | MIT |
| Tailwind CSS, `@tailwindcss/vite` | MIT |
| TypeScript | Apache-2.0 |
| Vitest, jsdom, `@testing-library/react`, `@testing-library/user-event`, `@testing-library/jest-dom` | MIT |
| `jsqr` | Apache-2.0 |
| `pngjs` | MIT |
| `@playwright/test` | Apache-2.0 |
| `@axe-core/playwright`, `axe-core` | MPL-2.0 |
