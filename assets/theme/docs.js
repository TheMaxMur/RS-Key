// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

(() => {
  const root = document.documentElement
  const appearance = document.querySelector('.appearance')
  const sidebar = document.querySelector('#mdbook-sidebar')
  const menu = document.querySelector('#mdbook-sidebar-toggle')
  const checkbox = document.querySelector('#mdbook-sidebar-toggle-anchor')
  const desktop = matchMedia('(min-width: 960px)')
  const jump = document.querySelector('.jump')

  function reflectTheme() {
    appearance.setAttribute('aria-pressed', root.classList.contains('ayu'))
  }
  appearance.addEventListener('click', () => {
    const theme = root.classList.contains('ayu') ? 'light' : 'ayu'
    document.getElementById('mdbook-theme-' + theme).click()
  })
  new MutationObserver(reflectTheme).observe(root, { attributes: true, attributeFilter: ['class'] })
  reflectTheme()

  function setMenu(open) {
    checkbox.checked = open
    checkbox.dispatchEvent(new Event('change'))
  }
  checkbox.checked = desktop.matches
  menu.setAttribute('aria-expanded', desktop.matches)
  menu.addEventListener('click', () => setMenu(!root.classList.contains('sidebar-visible')))
  desktop.addEventListener('change', () => setMenu(desktop.matches))
  document.querySelector('.scrim').addEventListener('click', () => setMenu(false))
  document.addEventListener('keydown', event => {
    if (event.key !== 'Escape') return
    if (jump.open) {
      jump.open = false
      jump.querySelector('summary').focus()
    }
    if (!desktop.matches && root.classList.contains('sidebar-visible')) {
      setMenu(false)
      menu.focus()
    }
  })
  document.addEventListener('click', event => {
    if (!jump.contains(event.target) || event.target.closest('a')) jump.open = false
  })

  const search = document.querySelector('#mdbook-search-wrapper')
  if (search) {
    const toggle = document.querySelector('#mdbook-search-toggle')
    // The stock search bar scrolls to the top. Keep the reader's place under the overlay.
    let position
    const remember = () => { if (search.classList.contains('hidden')) position = scrollY }
    toggle.addEventListener('click', remember, true)
    document.addEventListener('keydown', event => {
      if (event.key === '/' || event.key === 's') remember()
    }, true)
    new MutationObserver(() => {
      if (position === undefined) return
      window.scrollTo(0, position)
      if (search.classList.contains('hidden')) position = undefined
    }).observe(search, { attributes: true, attributeFilter: ['class'] })
    search.addEventListener('click', event => {
      if (event.target === search || event.target.closest('button')) {
        toggle.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
        toggle.focus({ preventScroll: true })
      }
    })
  }

  const active = sidebar.querySelector('a.active')
  active?.setAttribute('aria-current', 'page')
  const eyebrow = document.querySelector('.eyebrow span')
  if (active) eyebrow.textContent = active.textContent.trim()
  const chapter = sidebar.querySelector('.chapter')
  if (chapter) {
    // mdBook renders part titles and chapters as siblings in SUMMARY.md order.
    let section
    for (const item of [...chapter.children]) {
      if (item.classList.contains('part-title')) {
        const button = document.createElement('button')
        button.textContent = item.textContent
        item.replaceChildren(button)
        const list = document.createElement('ol')
        item.append(list)
        section = list
        button.addEventListener('click', () => showSection(list, list.hidden))
      } else if (section && item.querySelector('a')) {
        section.append(item)
      }
    }

    function showSection(list, open) {
      list.hidden = !open
      list.previousElementSibling.setAttribute('aria-expanded', open)
    }

    for (const list of chapter.querySelectorAll('.part-title > ol')) {
      showSection(list, list.contains(active))
      if (!list.hidden) eyebrow.textContent = list.previousElementSibling.textContent
    }

    for (const toggle of chapter.querySelectorAll('.chapter-fold-toggle')) {
      const row = toggle.closest('li')
      row.classList.toggle('expanded', row.contains(active))
      toggle.setAttribute('role', 'button')
      toggle.setAttribute('aria-label', 'Toggle subsections')
      toggle.tabIndex = 0
      const update = () => toggle.setAttribute('aria-expanded', row.classList.contains('expanded'))
      update()
      toggle.addEventListener('click', update)
      toggle.addEventListener('keydown', event => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault()
          toggle.click()
        }
      })
    }
  }

  // Keep the original Markdown diagram available when scripts are disabled.
  const original = document.querySelector('main img[src="images/what-it-is.svg"]')
  const overview = document.querySelector('#board-overview')
  if (original && overview) {
    const table = original.closest('p')?.previousElementSibling
    if (table?.matches('.table-wrapper')) {
      table.classList.add('facts')
      table.before(overview.content)
      original.closest('p').remove()
    }
  }

  const viewer = document.querySelector('.diagram-view')
  const canvas = viewer.querySelector('div')
  viewer.addEventListener('click', () => viewer.close())
  // Keep mdBook's chapter shortcuts out of the dialog, including Escape and arrows.
  viewer.addEventListener('keydown', event => event.stopPropagation())
  viewer.addEventListener('touchstart', event => event.stopPropagation(), { passive: true })

  function enlarge(event) {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return
    const diagram = event.currentTarget.querySelector('svg, img')
    if (!diagram) return
    event.preventDefault()
    // Move the SVG so Mermaid's marker IDs stay unique and the page keeps its height.
    const space = document.createElement('span')
    space.style.display = 'block'
    space.style.height = diagram.getBoundingClientRect().height + 'px'
    diagram.replaceWith(space)
    canvas.classList.toggle('mermaid', diagram.matches('svg'))
    if (diagram.viewBox) {
      const { width, height } = diagram.viewBox.baseVal
      canvas.style.setProperty('--diagram-width', width + 'px')
      canvas.style.setProperty('--diagram-ratio', width / height)
    }
    canvas.append(diagram)
    viewer.addEventListener('close', () => {
      canvas.classList.remove('mermaid')
      space.replaceWith(diagram)
    }, { once: true })
    viewer.showModal()
    canvas.scrollTo(0, 0)
  }

  for (const chart of document.querySelectorAll('main pre.mermaid')) {
    chart.tabIndex = 0
    chart.setAttribute('role', 'button')
    chart.setAttribute('aria-label', 'Enlarge diagram')
    chart.addEventListener('click', enlarge)
    chart.addEventListener('keydown', event => {
      if (event.key === 'Enter' || event.key === ' ') enlarge(event)
    })
  }
  for (const image of document.querySelectorAll('main img[src$=".svg"], main img[src^="data:image/svg+xml"]')) {
    const trigger = image.parentElement
    if (trigger.matches('label.checkbox-label') || trigger.href === image.src) {
      trigger.classList.add('diagram-link')
      trigger.addEventListener('click', enlarge)
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    const headings = sidebar.querySelector('.on-this-page')
    if (headings) {
      const outline = document.querySelector('aside .outline')
      const wide = matchMedia('(min-width: 1141px)')
      function placeOutline() {
        jump.open = false
        jump.hidden = wide.matches
        outline.hidden = !wide.matches
        const host = wide.matches ? outline : jump.querySelector('.outline')
        host.append(headings)
      }
      placeOutline()
      wide.addEventListener('change', placeOutline)
    }
    const box = sidebar.querySelector('mdbook-sidebar-scrollbox')
    if (active && (active.offsetTop < box.scrollTop || active.offsetTop > box.scrollTop + box.clientHeight - 48)) {
      box.scrollTop = active.offsetTop - box.clientHeight / 3
    }
  })
})()
