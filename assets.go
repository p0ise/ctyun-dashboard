package ctyundashboard

import "embed"

// StaticFS embeds the Web UI static files (index.html, app.js, style.css).
//
//go:embed app/static/*
var StaticFS embed.FS

// EcloudAssetsFS embeds public protocol credentials, CMSS installinfo.ini,
// and Path B pre/post TLS frame templates so the compiled binary is completely self-contained.
//
//go:embed app/ecloud_engine/public_credentials.json app/ecloud_engine/path_b/installinfo.ini app/ecloud_engine/path_b/templates/pre/*.bin app/ecloud_engine/path_b/templates/post/*.bin
var EcloudAssetsFS embed.FS
