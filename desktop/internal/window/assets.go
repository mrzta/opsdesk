package window

import _ "embed"

// The page is part of the program. It is served only from memory on https://tray.window/.
var (
	//go:embed index.html
	assetIndex []byte

	//go:embed app.css
	assetCSS []byte

	//go:embed app.js
	assetJS []byte
)
