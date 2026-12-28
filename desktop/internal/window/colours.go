package window

// Background is the page colour as AARRGGBB for a window's first paint.
const Background = "FF1C1814"

// Colours are the native window colours (COLORREF), the same as in app.css.
var Colours = struct {
	Page, Back, Raised, Line, Text, Soft, Primary, OnPrimary, Good, Bad uint32
}{Page: 0x14181C, Back: 0x0E1114, Raised: 0x1E242A, Line: 0x28313A, Text: 0xE2ECF4, Soft: 0xA0B1BF, Primary: 0xCCE6F4, OnPrimary: 0x0C1821, Good: 0xAECF63, Bad: 0x6482FF}
