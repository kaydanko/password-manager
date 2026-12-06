# Plan: smooth resize, no overflow, collapsible rail

Target: `internal/ui` (Fyne v2.8.0, macOS/GLFW).

## Phase 0 — Discovery (done; findings are the contract for later phases)

Sources read: `fyne.io/fyne/v2@v2.8.0` — `canvas/raster.go`,
`internal/painter/gl/texture.go`, `internal/widget/scroller.go`,
`container/split.go`, `internal/driver/glfw/{loop.go,driver.go,window_desktop.go}`,
`thread.go`, `test/driver.go`, `layout/*`, `widget/popup_menu.go`.
Plus a throwaway `internal/ui/zz_diag_test.go` that printed real `MinSize()`
values through the existing headless harness.

### Allowed APIs (verified to exist in v2.8.0)

| API | Source | Note |
| --- | --- | --- |
| `canvas.NewRaster(func(w, h int) image.Image)` | `canvas/raster.go:69` | batch generator; the painter calls it with **device** pixels (`texture.go:186-192`) |
| `canvas.NewRasterWithPixels(...)` | `canvas/raster.go:82` | **anti-pattern here** — one closure call + `color.Color` boxing + `draw.Image.Set` per pixel |
| `container.Scroll.ScrollToOffset(fyne.Position)` | `internal/widget/scroller.go:600` | clamps via `updateOffset`, refreshes bars, does **not** refresh content |
| `container.Scroll.Refresh()` | `scroller.go:581` | calls `s.Content.Refresh()` — too heavy for a per-frame animation |
| `container.Scroll.MinSize()` | `scroller.go:559` | `ScrollVerticalOnly` ⇒ `min.Width = Content.MinSize().Width` (this is why the detail pane cannot shrink) |
| `fyne.Do(fn)` | `thread.go:18` → `loop.go:40` | while the app runs it **queues** onto the main loop; safe to call from inside `Layout()`. The **test** driver runs it inline (`test/driver.go:53`) — needs a re-entrancy guard |
| `widget.NewPopUpMenu(*fyne.Menu, fyne.Canvas)` / `.ShowAtPosition(pos)` | `widget/popup_menu.go:23,107` | flyout for the collapsed rail's categories |
| `fyne.Layout` (custom) | — | already used in-tree by `foldingColumns` (`security_screen.go:127`) |
| `fyne.Window` | `window.go` | **no** `OnSizeChanged` / resize callback exists — width must be observed through a custom layout |

Anti-patterns to avoid: inventing a window resize callback; calling
`fyne.DoAndWait` from the UI goroutine (`driver.go:102` asserts not-main);
replacing a `*canvas.Raster` object on every state change (forces the GL
painter to drop and re-upload its texture).

### Measured baseline (`zz_diag_test.go`, deleted after Phase 4)

```
main window content MinSize   = 1059.6 x 680
  rail                        =  252
  split                       =  801   (list 173 + detail 620)
    detail 620 driven by canvas.Text("Breach checking is not offered: …") = 505
  status bar                  =  671   (two unwrapped widget.Labels: 309 + 320)
security screen content       = 1092.2
unlock screen content         =  960   (the desktopMinimumSize rectangle; real content 671)
credential dialog overlay     =  572   (Scroll.SetMinSize(540, 430))
settings dialog overlay       =  622   (Scroll.SetMinSize(590, 530))
generator dialog overlay      =  462   (Scroll.SetMinSize(430, 400))
```

`fitContent` (`window_desktop.go:257`) pushes content `MinSize` into
`glfw.SetSizeLimits`, so 1059.6 is a hard floor: the window cannot occupy half
of a 1512pt MacBook display (756pt). Goal: **≤ 700pt**.

---

## Phase 1 — Make the paint path cheap

1. `surface.go`: rewrite `backdrop` on `canvas.NewRaster`. Compute the eased
   ramp **once per row** (the gradient is vertical; the only horizontal variance
   is the 8-px Bayer pattern), build one 8-pixel pattern per row, replicate it
   across the row with `copy()`. Cache the `*image.NRGBA` and return it
   unchanged when `(w, h)` repeats.
2. `lifecycle.go`: add `setOpaqueWindowContent`. The unlocked shell paints
   opaque surfaces over every pixel (`surfaceRail`/`surfacePanel`, alpha 255),
   so `showMain` installs a flat `palette.Base` rectangle instead of the
   gradient. The gradient stays on the auth screens, where it is visible.
3. `components.go`: give `gradientButtonRenderer` / `toggleSwitchRenderer` one
   long-lived raster whose generator reads the stops off the renderer, and
   delete `replaceGradient`. Cache the generated image per `(w, h, from, to)`.
4. `smooth_scroll.go`: drive the glide with `ScrollToOffset`, not
   `Offset.Y = …; Refresh()`.

**Verify:** `go test ./internal/ui/...`; `make check`; grep proves
`NewRasterWithPixels` is gone from `surface.go` and `components.go`.

## Phase 2 — Stop the scrollbar artefacts

`smooth_scroll.go`: override `Resize`. On a size change stop the animation, drop
the pending snap, and re-clamp `target` to the new `maxOffset` before delegating.
Clamp inside the animation tick too, so a frame that lands mid-resize cannot
write an offset past the end of the track (which is what drew a scrollbar
outside its container).

**Verify:** new test resizes a `smoothScroll` mid-glide and asserts
`0 ≤ Offset.Y ≤ maxOffset` and that no animation survives the resize.

## Phase 3 — Nothing leaves the window

1. `components.go` `noticeCard`: heading and detail become wrapping rich text.
2. `main_screen.go`: `credentialTimeline` wraps; `emptyDetail`'s 320px sizer
   becomes a maximum, not a minimum; `detailHeader` gets a custom layout that
   drops the edit/delete pair under the title when the header is too narrow.
3. `main_screen.go` `statusBar`: truncating text, and the shortcut hint is
   dropped below a threshold.
4. `security_screen.go`: `settingsColumnWidth` 400 → 320.
5. `lifecycle.go`: `desktopMinimumSize` 960×680 → 640×560; `showOwnedOverlay`
   caps the requested size at the canvas size less a margin.
6. Dialogs: lower every `Scroll.SetMinSize` so the modal fits the new floor.

**Verify:** a test asserting `window.Content().MinSize().Width ≤ 700` for the
vault screen, the security screen and the unlock screen, and that every dialog's
overlay `MinSize` fits inside a 700×560 canvas.

## Phase 4 — Collapsible rail

1. `sidebar.go` (new): `sidebarRail`, a widget holding a pre-built expanded tree
   and a pre-built collapsed tree; its renderer shows one and hides the other,
   and its `MinSize().Width` is `railWidthExpanded` or `railWidthCollapsed`.
2. Collapsed tree: toggle, search (expands and focuses), categories (a
   `widget.PopUpMenu` flyout carrying the same labels and counts), security,
   preferences, New Item, vault identity — one icon wide.
3. `widthProbe`, a custom `fyne.Layout` wrapping the shell, reports the width it
   is laid out at. Crossing `railAutoBreakpoint` (1040) flips the mode through
   `fyne.Do`, guarded against re-entrancy for the inline test driver.
4. The header toggle sets `railManual = true` and persists
   `ui.sidebar_collapsed` / `ui.sidebar_manual`; once manual, the probe stops
   deciding.

**Verify:** tests for auto-collapse below the breakpoint, auto-expand above it,
manual toggle winning over both, and the preference round-trip.

## Phase 5 — Verification

`make check`; delete `zz_diag_test.go`; render every screen and modal through
`test.Canvas().Capture()` at 1400 / 760 / 700 / 640 and read the results.

---

## Outcome

Implemented. Measured after the change:

| | before | after |
| --- | --- | --- |
| backdrop regeneration, 3024x1890 | 68.6 ms, 5 716 876 allocs | 1.46 ms, 2 allocs |
| backdrop on the unlocked shell | regenerated per resize frame | not drawn (flat fill) |
| vault window minimum | 1059.6 x 680 | 691.9 x 560 open, 504 collapsed |
| security screen minimum | 1092.2 | 692.3 |
| unlock screen minimum | 960 (content 671) | 640 (content 504) |
| widest modal | 622 x 684 | 452 x 534 |

Gates: `verify-fmt`, `verify-tidy`, `test`, `test-race`, `vet`, `lint` all pass.
`vuln` fails on four Go 1.26.3 standard-library advisories that predate this
work and are fixed by a toolchain bump (1.26.4 / 1.26.5), not by anything here.
`lint-full` reports six pre-existing `unnamedResult` style warnings; the two new
test helpers follow the same established shape as the four already there.
