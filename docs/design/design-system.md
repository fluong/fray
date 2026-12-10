# Fray design system

The visual language of getfray.dev, written down so the dashboard, the docs and
anything else Fray ships look like one product.

**Source of truth:** the getfray.dev website stylesheet (`src/app.css` and
`src/lib/icons/Logo.svelte` in the website repository). The values below are
copied from it. When the two disagree, the website wins: update this page.

**Last synced:** 2026-12-10

## Principles

- **Plain and factual.** Fray reports security findings. The UI states what is
  true and avoids decoration, gradients and marketing flourish.
- **Severity is the only loud colour.** One green accent for brand and
  actions; red, orange and blue are reserved for high, medium and low.
- **Self-contained.** No third-party fonts, scripts or images. The dashboard's
  Content-Security-Policy restricts everything to its own origin, so the
  system uses system font stacks and inline SVG icons.
- **Light and dark from one set of tokens.** Every colour is a
  `light-dark()` pair; the user can force either theme.

## Logo

| Asset | Use |
|---|---|
| ![Fray mark](logo/fray-mark.svg) [`fray-mark.svg`](logo/fray-mark.svg) | Default: accent green on light backgrounds |
| [`fray-mark-dark-bg.svg`](logo/fray-mark-dark-bg.svg) | Accent green for dark backgrounds (`#8fd9c4`) |
| [`fray-mark-black.svg`](logo/fray-mark-black.svg) / [`fray-mark-white.svg`](logo/fray-mark-white.svg) | One-colour print, or where green clashes |
| ![Fray app icon](logo/fray-app-icon.svg) [`fray-app-icon.svg`](logo/fray-app-icon.svg) | Favicon and app icon: mark on a rounded green tile |
| [`fray-app-icon-512.png`](logo/fray-app-icon-512.png) | Raster app icon (512 × 512) where SVG is not accepted, such as the GitHub App avatar |

**The mark** is a stylised **F** drawn as a data-flow graph: three nodes joined
by flows. It is a 5-unit round-capped stroke with 4.5-radius nodes, drawn in a
30 × 40 box (aspect 3:4).

**Lockup.** In headers the mark sits left of the wordmark **fray**: lowercase,
weight 700, letter-spacing −0.03em, at `--text-xl` with a 28 px mark and
`--space-2` gap. The mark takes `--accent`; the word takes `--fg`. There is no
wordmark file: set the word in the system font so it matches surrounding text.

**Do**

- Keep clear space of at least one node diameter (9 units) around the mark.
- Use it at 16 px tall or larger; below that use the app icon.
- Use `currentColor` when inlining the SVG so it follows the theme.

**Don't**

- Recolour the mark in severity colours, add effects, outline it or rotate it.
- Write the name in capitals in the wordmark. In running text it is "Fray".

## Colour

Light / dark values. Use the token, never the hex.

| Token | Light | Dark | Use |
|---|---|---|---|
| `--bg` | `#f4f1ea` | `#141311` | Page background (warm paper) |
| `--bg-raised` | `#fffcf7` | `#1e1c19` | Panels, cards, inputs, buttons |
| `--fg` | `#1c1915` | `#f4f1ea` | Body text |
| `--muted` | `#5e584e` | `#b7b0a4` | Secondary text, captions, labels |
| `--line` | `#e3ddd2` | `#322e28` | Dividers and card borders |
| `--accent` | `#0c5c48` | `#8fd9c4` | Brand, primary buttons, links in brand contexts, kickers |
| `--accent-fg` | `#f4fffb` | `#10241e` | Text on `--accent` |
| `--code-bg` | `#ebe6dc` | `#241f1a` | Code blocks |
| `--focus` | `#0c5c48` | `#8fd9c4` | Focus ring |

### Severity

| Severity | Text (light / dark) | Background (light / dark) |
|---|---|---|
| High | `#9f1239` / `#fecdd3` | `#ffe4e6` / `#4c0519` |
| Medium | `#9a3412` / `#fed7aa` | `#ffedd5` / `#431407` |
| Low | `#1e3a8a` / `#bfdbfe` | `#dbeafe` / `#172554` |

Tokens: `--severity-{high,medium,low}` and `--severity-{high,medium,low}-bg`.
Always pair a severity colour with its word ("High"); never use colour alone.

### Contrast

Measured WCAG 2 contrast ratios for the pairs in use:

| Pair | Light | Dark |
|---|---|---|
| `--fg` on `--bg` | 15.5:1 | 16.5:1 |
| `--muted` on `--bg` | 6.2:1 | 8.6:1 |
| `--accent` on `--bg` | 7.1:1 | 11.4:1 |
| `--accent-fg` on `--accent` | 7.8:1 | 10.0:1 |
| High text on high background | 6.7:1 | 11.1:1 |
| Medium text on medium background | 6.4:1 | 11.6:1 |
| Low text on low background | 8.5:1 | 10.3:1 |
| `--line` on `--bg` | 1.2:1 | — |

All text pairs pass AA. `--line` is decorative only: it is too faint to be the
only boundary of an input or control, which needs 3:1 against its background.

## Typography

| Token | Value |
|---|---|
| `--font` | `ui-sans-serif, system-ui, -apple-system, 'Segoe UI', sans-serif` |
| `--mono` | `ui-monospace, 'SFMono-Regular', 'SF Mono', Menlo, Consolas, monospace` |
| `--text-sm` | 0.875rem (14 px) |
| `--text` | 1rem (16 px), line-height 1.55 |
| `--text-lg` | 1.125rem (18 px) |
| `--text-xl` | 1.5rem (24 px) |
| `--text-2xl` | `clamp(2rem, 4vw, 3.25rem)` |

- `h1`: `--text-2xl`, line-height 1.12, letter-spacing −0.02em, max 22ch.
- `h2`: `--text-xl`, line-height 1.25.
- Body copy max 62ch. Lede: `--text-lg` in `--muted`.
- Labels (`.kicker`, panel headings, footer labels): `--text-sm`, weight 700,
  uppercase, letter-spacing 0.04–0.06em.
- Weight 650 for buttons, severity pills and definition terms.
- `--mono` for rule ids, digests, commits, config and code.

## Space, shape, layout

| Token | Value | | Token | Value |
|---|---|---|---|---|
| `--space-1` | 0.25rem | | `--radius-sm` | 0.375rem |
| `--space-2` | 0.5rem | | `--radius` | 0.75rem |
| `--space-3` | 0.75rem | | `--radius-pill` | 999px |
| `--space-4` | 1rem | | `--content` | 72rem max width |
| `--space-5` | 1.5rem | | `--header-h` | 4rem |
| `--space-6` | 2rem | | | |
| `--space-7` | 3rem | | | |
| `--space-8` | 4.5rem | | | |

- Content column: `width: min(100% - 2rem, var(--content))`, centred.
- One breakpoint at **48rem**: below it, the nav collapses behind a menu button
  and grids drop to one column. A second at 64rem widens the hero.
- Borders are 1 px `--line`. No shadows. A dashed border marks a boundary
  (CI boundary, trust boundary).

## Components

Class names are from the website stylesheet.

| Component | Class | Spec |
|---|---|---|
| Primary button | `.button` | `--accent` fill, `--accent-fg` text, pill radius, `0.55rem 0.95rem` padding, `--text-sm`, weight 650 |
| Secondary button | `.button.secondary` | Transparent, `--fg` text, `--line` border |
| Icon button | `.theme-toggle`, `.nav-toggle` | 2.5rem square, `--bg-raised`, `--line` border, `--radius-sm` |
| Panel / card | `.panel`, `.card` | `--bg-raised`, `--line` border, `--radius`; padding `--space-4` (panel) or `--space-5` (card) |
| Severity pill | `.severity.severity-{high,medium,low}` | Pill radius, `--text-sm`, weight 650, severity text on severity background |
| Code block | `.code-block` | `--code-bg`, `--line` border, `--radius`; toolbar with label and Copy button |
| Table | `table` in `.table-wrap` | Full width, `--space-3` cell padding, `--line` row rules, horizontal scroll on overflow |
| Definition list | `.meta` | Two columns; terms `--muted`, weight 650 |
| Form field | `.filters input/select` | `--bg-raised`, `--line` border, `--radius-sm`, label above at `--text-sm` weight 650 |
| PR comment preview | `.pr-comment` | Panel with a 4 px `--severity-high` left rule |
| Header | `.site-header` | Sticky, `--bg` at 92% with blur, bottom `--line` |

**Interaction.** Colour transitions are 0.15s ease and are switched off under
`prefers-reduced-motion`. Focus is a 2 px `--focus` outline offset 3 px on
every focusable element. A "Skip to content" link comes first in every page.

**Icons.** Inline SVG, 24 px grid, `currentColor`, stroke style matching the
mark. Decorative icons get `aria-hidden="true"`; icon-only buttons get a
visually hidden label.

## Applying it to the dashboard

The [dashboard wireframes](../wireframes/README.md) use this system:

| Dashboard element | Token |
|---|---|
| Page, panels, dividers | `--bg`, `--bg-raised`, `--line`, `--radius` |
| Header | Logo lockup, `--bg` with a bottom `--line` |
| Selected filter chips, active tab underline, meters | `--accent` / `--accent-fg` |
| Primary call to action | `.button` (pill, `--accent`) |
| Secondary actions | `.button.secondary`, with the control border below |
| Severity chips | `.severity-{high,medium,low}` |
| Digests, commits, rule ids, config | `--mono`; code blocks on `--code-bg` |

**Gaps (proposals, not yet decided):**

- **Control border.** `--line` is too faint for inputs, selects and secondary
  buttons (1.2:1). The wireframes use `#8a8378` (3.3:1 on `--bg`, 3.7:1 on
  `--bg-raised`) as a proposed `--control-line` token. The website does not
  have it yet.
- **Status states.** The site has no tokens for merge-gate and status states.
  Suggested, reusing existing colours so no new hues appear:
  - **Blocked** gate and **Expired / over-cap** warnings: severity-high colours.
  - **Skipped** (rate limit, not enrolled) and **Expiring soon**: severity-medium
    colours.
  - **Passed** and **Mitigated**: `--accent` text with a check icon; no new green.
  - **Unverified** and **Waived**: `--muted` text with a dashed `--line` pill.

## Assets

- Logo files: [`docs/design/logo/`](logo/)
- Wireframes: [`docs/wireframes/`](../wireframes/README.md)
