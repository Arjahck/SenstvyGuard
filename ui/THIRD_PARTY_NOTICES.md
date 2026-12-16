# Third-party notices: SenstvyGuard admin UI

The admin UI's look follows the [Oxide web console](https://github.com/oxidecomputer/console). The Oxide name and logo
are not used.

## Mozilla Public License 2.0 files (Oxide Computer Company)

These files in `src/vendor/oxide/` are covered by the MPL-2.0 (https://mozilla.org/MPL/2.0/). Their source is this
folder; the originals are in https://github.com/oxidecomputer/console. Files marked "Modified for SenstvyGuard" in
their header were changed as described there.

| file | original |
|---|---|
| `classed.ts` | `app/util/classed.ts` |
| `Table.tsx` | `app/ui/lib/Table.tsx` (modified) |
| `table.css` | `app/ui/styles/components/table.css` |
| `side-modal.css` | `app/ui/styles/components/side-modal.css` |
| `PageHeader.tsx` | `app/ui/lib/PageHeader.tsx` (modified) |
| `EmptyMessage.tsx` | `app/ui/lib/EmptyMessage.tsx` (modified) |
| `layout.ts` | `app/layouts/helpers.tsx` (modified: class strings only) |
| `base.css` | `app/ui/styles/index.css`, `app/ui/styles/vars.css` (modified: excerpt) |

All other files in `src/` are SenstvyGuard's own; the MPL does not extend to them (MPL-2.0 §3.3).

## npm packages (bundled)

| package | licence |
|---|---|
| `@oxide/design-system` (styles, icons, Badge, Button, Checkbox) | MPL-2.0 AND Apache-2.0 |
| `react`, `react-dom` | MIT |
| `react-router` | MIT |
| `classnames` | MIT |
| `@fontsource/inter` (Inter typeface) | SIL Open Font License 1.1 |
| `@fontsource/ibm-plex-mono` (IBM Plex Mono typeface) | SIL Open Font License 1.1 |

Oxide's own typefaces (Suisse Int'l, GT America Mono) are commercial and are not included.
