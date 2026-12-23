// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

// The generated initializer looks for the pre-0.5 theme button IDs.
// Follow the applied theme, including the system preference.
(() => {
    if (!document.querySelector(".mermaid")) return
    const root = document.documentElement
    const isDark = () => ["ayu", "navy", "coal"].some(name => root.classList.contains(name))
    const dark = isDark()
    mermaid.initialize({ startOnLoad: true, theme: dark ? "dark" : "default" })
    new MutationObserver(() => {
        if (isDark() !== dark) location.reload()
    }).observe(root, { attributes: true, attributeFilter: ["class"] })
})()
