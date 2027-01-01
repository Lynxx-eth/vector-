# Exposure Intelligence — Design System

## Product tone

A professional security operations console: calm, precise, information-dense and credible. Avoid decorative cyberpunk tropes, excessive glass effects, animated backgrounds, mascots, emoji, AI-generated hero art and ornamental stock photography.

## Visual foundations

- **Canvas:** near-black navy (`#0a1015`).
- **Panels:** restrained blue-black (`#111a21`) with quiet border contrast (`#26343d`).
- **Primary accent:** muted operational green (`#8fc5a7`).
- **Severity:** red for critical, amber for high, muted gold for medium and green for low. Severity is always written in text; colour is never the only signal.
- **Typography:** Manrope for interface text; DM Mono for IDs, compact metadata and technical labels. System fallbacks remain available.
- **Spacing:** consistent 4 / 8 / 12 / 16 / 24 px rhythm.
- **Radius:** 5–10 px; no oversized pill cards.

## Iconography

Use `lucide-react` components only. Icons render as inline SVGs, are tree-shakeable and can be sized/stroked consistently. Do not use emoji as icons, Unicode symbols, text glyph substitutes or random icon packs. Decorative icons should be hidden from assistive technology; icon-only buttons need an accessible label.

Reference: https://lucide.dev/guide/react

## Motion principles

Motion communicates state; it must not decorate inactivity.

- Page changes: 180 ms opacity plus a small 6–8 px vertical offset.
- Drawers: short spring transition with a restrained horizontal slide.
- Dialogs: 160–200 ms fade and a subtle 8–12 px rise.
- Filtering/reordering: Motion layout transitions on short lists only.
- Hover: 120–160 ms border/background change and at most a 1–2 px lift.
- Charts: use Recharts' normal data transitions; no pulsing or perpetual motion.
- Never auto-play a large motion sequence or animate the entire canvas.
- `MotionConfig reducedMotion="user"` respects the operating-system reduced-motion preference. CSS also reduces transition duration for that preference.

References:
- Motion React: https://motion.dev/docs/react
- Exit transitions and inert exiting content: https://motion.dev/docs/react-animate-presence
- Layout transitions: https://motion.dev/docs/react-layout-animations
- Reduced-motion hook: https://motion.dev/docs/react-use-reduced-motion
- Accessibility: https://motion.dev/docs/react-accessibility

## Imagery policy

This is an operational dashboard, not a marketing landing page. Real product imagery would not add useful information to a findings table or an asset inventory. Use data visualizations and the locally hosted geographic boundary asset in `public/world-map.svg`. Its provenance and license are recorded in `docs/THIRD-PARTY-LICENSES.md`. Use actual source logos only where they identify a connected integration. Do not add generic stock photos of hooded people, server rooms or glowing locks.

## Interaction and accessibility

- Every navigation item opens a distinct screen.
- Interactive rows support keyboard Enter/Space and visible focus.
- Dialogs trap focus, close with Escape and restore focus on exit.
- Form fields have labels and error feedback.
- Buttons describe their action; icon-only buttons have `aria-label`.
- Status and severity are expressed in text.
- Reduced motion is respected.
- Layouts adapt down to 320 px viewport width.
- No hover-only critical action.
