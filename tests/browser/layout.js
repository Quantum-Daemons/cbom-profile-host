// Runs in the page: what is wrong with the layout as it is drawn now, as a list of strings.
//   overflow  a text that leaves a box it is in (a border, a background or a table cell)
//   broken    a word of up to 16 letters or digits split over two lines
//   overlap   two texts drawn over each other
//   arrow     an arrow of the diagram that touches a text or a box, or is not between two boxes
//   sideways  the page scrolls sideways
//   contrast  a text under 4.5:1 against its background (WCAG 2.2, 1.4.3)
(() => {
  const found = [], root = document.documentElement;
  const say = (e) => e.tagName.toLowerCase() + (e.id ? "#" + e.id : "") + " \"" + e.textContent.trim().slice(0, 40) + "\"";
  const canvas = new OffscreenCanvas(1, 1).getContext("2d", { willReadFrequently: true });
  const rgba = (c) => { canvas.clearRect(0, 0, 1, 1); canvas.fillStyle = c; canvas.fillRect(0, 0, 1, 1); return [...canvas.getImageData(0, 0, 1, 1).data]; };
  const light = (c) => { const [r, g, b] = c.map((v) => (v /= 255) <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
  const behind = (e) => { for (; e; e = e.parentElement) { const c = rgba(getComputedStyle(e).backgroundColor); if (c[3] === 255) return c; } return [255, 255, 255, 255]; };
  if (root.scrollWidth > root.clientWidth) found.push("sideways: " + root.scrollWidth + " > " + root.clientWidth);
  const texts = [], walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n; (n = walk.nextNode());) {
    const e = n.parentElement;
    if (!n.data.trim() || !e.checkVisibility({ visibilityProperty: true }) || e.closest(".visually-hidden, .skip, script, option, pre")) continue;
    if (matchMedia("(max-width: 48rem)").matches && e.closest("thead")) continue;  // read out only
    const range = document.createRange(); range.selectNodeContents(n);
    const rects = [...range.getClientRects()].filter((r) => r.width > 1 && r.height > 1);
    if (rects.length) texts.push({ e, rects });
    if (!e.closest(".mono, code")) for (const word of n.data.matchAll(/[A-Za-z0-9]{2,}/g)) {
      if (word[0].length > 16) continue;
      range.setStart(n, word.index); range.setEnd(n, word.index + word[0].length);
      const lines = [...range.getClientRects()].filter((r) => r.width > 1);
      if (lines.some((r) => r.top >= lines[0].bottom - 4)) found.push("broken: " + word[0] + " in " + say(e));
    }
  }
  for (const { e, rects } of texts) {
    for (let box = e; box && box !== document.body; box = box.parentElement) {
      const s = getComputedStyle(box), b = box.getBoundingClientRect();
      if (s.display === "inline" || !(parseFloat(s.borderTopWidth) || parseFloat(s.borderLeftWidth) || rgba(s.backgroundColor)[3])) continue;
      if (rects.some((r) => r.left < b.left - 1 || r.right > b.right + 1 || r.top < b.top - 1 || r.bottom > b.bottom + 1)) found.push("overflow: " + say(e) + " leaves " + say(box));
    }
    const s = getComputedStyle(e), bg = behind(e), [a, b] = [light(rgba(s.color).slice(0, 3)), light(bg.slice(0, 3))].sort((x, y) => y - x);
    const ratio = (a + 0.05) / (b + 0.05);
    if (ratio < 4.5) found.push("contrast: " + ratio.toFixed(2) + " " + say(e));
  }
  const hit = (p, q, by) => Math.min(p.right, q.right) - Math.max(p.left, q.left) > by && Math.min(p.bottom, q.bottom) - Math.max(p.top, q.top) > by;
  // Text that scrolls under the fixed tabs is not drawn over them; line boxes may touch by a few pixels.
  const free = texts.filter((t) => !t.e.closest("#tabs"));
  free.forEach((t, i) => free.slice(i + 1).forEach((u) => {
    if (t.rects.some((r) => u.rects.some((q) => hit(r, q, 4)))) found.push("overlap: " + say(t.e) + " and " + say(u.e));
  }));
  for (const arrow of document.querySelectorAll(".arrow")) {
    if (!arrow.checkVisibility()) continue;
    const r = arrow.getBoundingClientRect(), to = arrow.nextElementSibling.getBoundingClientRect();
    const from = arrow.parentElement.previousElementSibling.querySelector(".box").getBoundingClientRect();
    if (texts.some((t) => t.rects.some((q) => hit(r, q, 0)))) found.push("arrow: over a text");
    if (hit(r, to, 0) || hit(r, from, 0)) found.push("arrow: over a box");
    const down = r.top >= from.bottom && r.bottom <= to.top, across = r.left >= from.right && r.right <= to.left;
    if (!down && !across) found.push("arrow: not between its boxes");
  }
  return { texts: texts.length, arrows: [...document.querySelectorAll(".arrow")].filter((a) => a.checkVisibility()).length, found: [...new Set(found)] };
})()
