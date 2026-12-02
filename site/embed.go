// Package site contains the public files served by ratchet-site.
package site

import "embed"

//go:embed index.html styles.css site.js assets
var Files embed.FS
