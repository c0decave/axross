"""axross-notepad's logo, added to ui.icon_provider when this is imported."""

from __future__ import annotations

from PyQt6.QtGui import QIcon

from ui import icon_provider as IP

# Full colour, copied from its packaging/icons/src: a brand mark is not
# recoloured by the palette.
_NOTEPAD = """\
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128">
  <defs>
    <linearGradient id="np-ground" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#1A2026"/><stop offset="1" stop-color="#0D1013"/></linearGradient>
  </defs>
  <rect x="8" y="8" width="112" height="112" rx="26" fill="url(#np-ground)"/>
  <rect x="9.5" y="9.5" width="109" height="109" rx="24.5" fill="none" stroke="#F7B83D" stroke-width="3" opacity="0.5"/>
  <path d="M30 40 h40 l16 16 v50 a6 6 0 0 1 -6 6 h-44 a6 6 0 0 1 -6 -6 v-60 a6 6 0 0 1 6 -6 z" fill="#ECEFF2"/>
  <path d="M70 40 l16 16 h-12 a4 4 0 0 1 -4 -4 z" fill="#C3C8CC"/>
  <g stroke-linecap="round" stroke-width="5">
    <line x1="38" y1="66" x2="50" y2="66" stroke="#D98A12"/>
    <line x1="55" y1="66" x2="74" y2="66" stroke="#1C7FD0"/>
    <line x1="46" y1="78" x2="56" y2="78" stroke="#7B3FB8"/>
    <line x1="61" y1="78" x2="78" y2="78" stroke="#2B8A45"/>
    <line x1="46" y1="90" x2="68" y2="90" stroke="#9DA2A8"/>
    <line x1="38" y1="102" x2="46" y2="102" stroke="#D98A12"/>
  </g>
  <rect x="52" y="97" width="3.5" height="11" rx="1.2" fill="#F7B83D"/>
  <g stroke="#14B8A6" stroke-linecap="round">
    <line x1="98" y1="30" x2="98" y2="21" stroke-width="1.3" opacity="0.75"/>
    <line x1="98" y1="30" x2="107" y2="30.7" stroke-width="1.3" opacity="0.75"/>
    <line x1="91" y1="23" x2="105" y2="37" stroke-width="2.4"/>
    <line x1="105" y1="23" x2="91" y2="37" stroke-width="2.4"/>
  </g>
  <g fill="#7DD3FC" opacity="0.45">
    <circle cx="98" cy="30" r="4.6"/>
    <circle cx="91" cy="23" r="3"/>
    <circle cx="105" cy="23" r="2.7"/>
    <circle cx="91" cy="37" r="2.7"/>
    <circle cx="105" cy="37" r="3"/>
  </g>
  <g fill="#FFFFFF">
    <circle cx="98" cy="30" r="2.1"/>
    <circle cx="91" cy="23" r="1.4"/>
    <circle cx="105" cy="23" r="1.3"/>
    <circle cx="91" cy="37" r="1.3"/>
    <circle cx="105" cy="37" r="1.4"/>
  </g>
  <g fill="#7DD3FC">
    <circle cx="98" cy="21" r="1.1"/>
    <circle cx="107" cy="30.7" r="1.1"/>
    <circle cx="93.5" cy="33.2" r="0.6" opacity="0.7"/>
    <circle cx="102.1" cy="26.4" r="0.6" opacity="0.7"/>
    <circle cx="89" cy="30" r="0.55" opacity="0.6"/>
  </g>
</svg>
"""
# The drawing for small places (menus, lists): a tile in a middle tone, which
# reads on light and on dark surfaces alike - the logo's own dark ground did
# not on a dark one.
_GROUND = "#2B7FC4"
_PAGE = "#ECEFF2"
_DARK = "#0D1013"
_SMALL = """\
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16">
  <rect x="0.5" y="0.5" width="15" height="15" rx="3.5" fill="{ground}"/>
  <path d="M4.5 3.5 h5 l2 2 v7 h-7 z" fill="{page}"/>
  <rect x="5.5" y="6.5" width="2.5" height="1.2" fill="{a}"/>
  <rect x="8.5" y="6.5" width="2" height="1.2" fill="{b}"/>
  <rect x="6.5" y="8.8" width="3.5" height="1.2" fill="{c}"/>
  <rect x="5.5" y="10.6" width="1.2" height="1.4" fill="{a}"/>
</svg>
"""
#: Up to this size the small drawing is used.
_SMALL_UP_TO = 32


def draw(size: int, tint: str | None) -> QIcon:
    """The logo at *size*. Under a theme tint: the tile in the tint, the page
    dark with its lines in the tint."""
    if tint:
        small = _SMALL.format(ground=tint, page=_DARK, a=tint, b=tint, c=tint)
    else:
        small = _SMALL.format(ground=_GROUND, page=_PAGE, a="#D98A12", b="#1C7FD0", c="#2B8A45")
    result = QIcon(IP.svg_pixmap(small if tint or size <= _SMALL_UP_TO else _NOTEPAD, size))
    result.addPixmap(IP.svg_pixmap(small, 16))
    return result


IP.register_logo("notepad", draw, _NOTEPAD)
