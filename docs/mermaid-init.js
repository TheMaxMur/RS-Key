// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

(() => {
    if (!document.querySelector(".mermaid")) return
    const root = document.documentElement
    const styles = getComputedStyle(root)
    const color = name => styles.getPropertyValue("--" + name).trim()
    const ink = color("ink")
    const blue = color("action")
    const active = color("active")
    const paper = color("paper")
    const line = color("wire")
    const outline = color("outline")
    const dark = styles.colorScheme === "dark"

    mermaid.initialize({
        startOnLoad: false,
        theme: "base",
        fontFamily: "Geist, system-ui, sans-serif",
        flowchart: {
            curve: "linear",
            padding: 12,
            nodeSpacing: 30,
            rankSpacing: 44,
            subGraphTitleMargin: { top: 10, bottom: 14 },
        },
        themeVariables: {
            darkMode: dark,
            background: paper,
            primaryColor: color("surface"),
            primaryTextColor: ink,
            primaryBorderColor: color("edge"),
            lineColor: line,
            textColor: ink,
            clusterBkg: "transparent",
            clusterBorder: color("edge"),
            edgeLabelBackground: paper,
            actorBkg: active,
            actorBorder: outline,
            actorTextColor: ink,
            actorLineColor: color("guide"),
            signalColor: line,
            signalTextColor: ink,
            labelBoxBkgColor: active,
            labelBoxBorderColor: outline,
            labelTextColor: ink,
            loopTextColor: ink,
            noteBkgColor: color("control"),
            noteBorderColor: outline,
            noteTextColor: ink,
        },
    })
    document.fonts.ready.then(() => mermaid.run({
        querySelector: "pre.mermaid",
        postRenderCallback(id) {
            const svg = document.getElementById(id)
            // Only replace ordinary arrowheads. Other markers carry protocol meaning.
            for (const marker of svg.querySelectorAll('marker[id$="-pointEnd"], marker[id$="-pointStart"], marker#arrowhead')) {
                const path = marker.querySelector("path")
                if (!path) continue
                path.setAttribute("d", marker.id.endsWith("Start") ? "M8 1 2 5 8 9" : "M2 1 8 5 2 9")
                path.style.cssText = `fill:none;stroke:${line};stroke-width:1.55;stroke-linecap:round;stroke-linejoin:round`
            }
            // Centered group titles overlap connectors entering from above.
            for (const group of svg.querySelectorAll(".cluster")) {
                const title = group.querySelector(".cluster-label")
                const box = group.querySelector("rect")
                if (title && box) {
                    for (const label of title.querySelectorAll("span, p")) label.style.color = blue
                    title.setAttribute("transform", `translate(${box.x.baseVal.value + 16} ${box.y.baseVal.value + 8})`)
                }
            }
        },
    }))

    // Mermaid bakes literal colors into the generated SVG.
    new MutationObserver(() => {
        if ((styles.colorScheme === "dark") !== dark) location.reload()
    }).observe(root, { attributes: true, attributeFilter: ["class"] })
})()
