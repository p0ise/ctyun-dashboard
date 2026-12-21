package ctyundashboard

import "embed"

// StaticFS contains the dashboard UI only. No operator credentials are compiled in.
//
//go:embed app/static/index.html app/static/desktop.html app/static/style.css app/static/mark.svg
//go:embed app/static/app.js app/static/core.js app/static/accounts.js app/static/settings.js
//go:embed app/static/art.js app/static/icons.js app/static/qr.js app/static/ecloud_remote.js
//go:embed app/static/desktop_input.js app/static/desktop_video.js
var StaticFS embed.FS
