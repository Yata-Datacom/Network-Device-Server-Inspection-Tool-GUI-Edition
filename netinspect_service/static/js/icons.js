/* 线性图标集（24×24，stroke=currentColor）。全部内联，离线可用。 */

const P = {
  overview: '<rect x="3" y="3" width="7.5" height="7.5" rx="2"/><rect x="13.5" y="3" width="7.5" height="7.5" rx="2"/><rect x="3" y="13.5" width="7.5" height="7.5" rx="2"/><rect x="13.5" y="13.5" width="7.5" height="7.5" rx="2"/>',
  single: '<rect x="3" y="4" width="18" height="16" rx="3"/><path d="M7.5 9.5l3 2.5-3 2.5M13 15h4"/>',
  batch: '<path d="M12 3l9 4.5-9 4.5-9-4.5z"/><path d="M3 12.5l9 4.5 9-4.5M3 17l9 4.5 9-4.5"/>',
  backup: '<path d="M4 15.5V7a3 3 0 0 1 3-3h10a3 3 0 0 1 3 3v8.5"/><rect x="3" y="15" width="18" height="6" rx="2"/><path d="M10 18h4"/>',
  testing: '<path d="M9 3h6M10 3v6.2L4.6 18a2.4 2.4 0 0 0 2.1 3.6h10.6a2.4 2.4 0 0 0 2.1-3.6L14 9.2V3"/><path d="M7.6 15h8.8"/>',
  traffic: '<path d="M4 18a8 8 0 1 1 16 0"/><path d="M12 18l4.2-5"/><circle cx="12" cy="18" r="1.4"/>',
  security: '<path d="M12 3l7.5 3v6c0 4.4-3.1 8.2-7.5 9.4C7.6 20.2 4.5 16.4 4.5 12V6z"/><path d="M9 12.2l2.2 2.2L15.4 10"/>',
  probes: '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4"/><path d="M12 12l6-6"/><circle cx="12" cy="12" r="0.8" fill="currentColor"/>',
  ring: '<path d="M12 12m-3 0a3 3 0 1 0 6 0 3 3 0 1 0-6 0"/><path d="M6.5 6.5a8 8 0 0 0 0 11M17.5 6.5a8 8 0 0 1 0 11"/>',
  profiles: '<circle cx="9" cy="8.5" r="3.4"/><path d="M3.2 19.5a5.8 5.8 0 0 1 11.6 0"/><path d="M16.5 5.4a3.4 3.4 0 0 1 0 6.4M18 14.3a5.8 5.8 0 0 1 2.8 5.2"/>',
  search: '<circle cx="11" cy="11" r="6.5"/><path d="M20 20l-4.2-4.2"/>',
  play: '<path d="M7 4.8v14.4L19 12z"/>',
  stop: '<rect x="6.5" y="6.5" width="11" height="11" rx="2"/>',
  download: '<path d="M12 4v10.5M7.5 10.5L12 15l4.5-4.5M5 19.5h14"/>',
  refresh: '<path d="M19.5 12a7.5 7.5 0 1 1-2.2-5.3"/><path d="M19.8 4.5v4.2h-4.2"/>',
  folder: '<path d="M3.5 7.5A2 2 0 0 1 5.5 5.5h3.6l2 2.2h7.4a2 2 0 0 1 2 2v7.8a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"/>',
  file: '<path d="M13.5 3.5H7a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V9z"/><path d="M13.5 3.5V9H19"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  trash: '<path d="M4.5 7h15M9.5 7V5.2a1.2 1.2 0 0 1 1.2-1.2h2.6a1.2 1.2 0 0 1 1.2 1.2V7M6.5 7l.9 11.3a1.6 1.6 0 0 0 1.6 1.5h5.9a1.6 1.6 0 0 0 1.6-1.5L17.5 7"/>',
  edit: '<path d="M15.8 4.6l3.6 3.6L8.2 19.4l-4.2.9.9-4.2z"/><path d="M13.5 6.9l3.6 3.6"/>',
  check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
  x: '<path d="M6 6l12 12M18 6L6 18"/>',
  chevron: '<path d="M9 6l6 6-6 6"/>',
  copy: '<rect x="8.5" y="8.5" width="11" height="11" rx="2"/><path d="M15.5 8.5V6.2a1.7 1.7 0 0 0-1.7-1.7H6.2A1.7 1.7 0 0 0 4.5 6.2v7.6a1.7 1.7 0 0 0 1.7 1.7h2.3"/>',
  link: '<path d="M10 13.5a4 4 0 0 0 5.7 0l2.6-2.6a4 4 0 0 0-5.7-5.7l-1.2 1.2"/><path d="M14 10.5a4 4 0 0 0-5.7 0l-2.6 2.6a4 4 0 0 0 5.7 5.7l1.2-1.2"/>',
  clock: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
  cpu: '<rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9.5 3.5v3M14.5 3.5v3M9.5 17.5v3M14.5 17.5v3M3.5 9.5h3M3.5 14.5h3M17.5 9.5h3M17.5 14.5h3"/>',
  alert: '<path d="M12 4.2l8.3 14.3H3.7z"/><path d="M12 10v4M12 16.4v.2"/>',
  zap: '<path d="M13 3L5.5 13.5H11L10 21l8-10.5h-5.5z"/>',
  eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.8"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 14.5a1.6 1.6 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.6 1.6 0 0 0-2.7 1.1v.2a2 2 0 1 1-4 0v-.1a1.6 1.6 0 0 0-2.7-1.1l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.6 1.6 0 0 0-1.1-2.7h-.2a2 2 0 1 1 0-4h.1a1.6 1.6 0 0 0 1.1-2.7l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.6 1.6 0 0 0 2.7-1.1v-.2a2 2 0 1 1 4 0v.1a1.6 1.6 0 0 0 2.7 1.1l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.6 1.6 0 0 0 1.1 2.7h.2a2 2 0 1 1 0 4h-.1a1.6 1.6 0 0 0-.3 1.1z"/>',
  arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  terminal: '<rect x="3" y="4.5" width="18" height="15" rx="2.5"/><path d="M7.5 10l2.5 2-2.5 2M12.5 14.5h4"/>',
  plug: '<path d="M9 3.5v5M15 3.5v5M6.5 8.5h11v3a5.5 5.5 0 0 1-11 0z"/><path d="M12 17v3.5"/>',
  network: '<circle cx="12" cy="5" r="2.4"/><circle cx="5" cy="18.5" r="2.4"/><circle cx="19" cy="18.5" r="2.4"/><path d="M10.4 6.9L6.4 16.3M13.6 6.9l4 9.4M7.4 18.5h9.2"/>',
  save: '<path d="M5 4.5h11l3.5 3.5v11a1 1 0 0 1-1 1h-13a1 1 0 0 1-1-1v-13a1 1 0 0 1 1-1z"/><path d="M8 4.5v4.2h6.5V4.5M8 19.5v-5.6h8v5.6"/>',
  bolt: '<path d="M11 3L4.5 13.2h6L9.8 21l7.7-11h-6z"/>',
  moon: '<path d="M20 14.2A8.2 8.2 0 0 1 9.8 4a8.2 8.2 0 1 0 10.2 10.2z"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2.8v2.4M12 18.8v2.4M4.9 4.9l1.7 1.7M17.4 17.4l1.7 1.7M2.8 12h2.4M18.8 12h2.4M4.9 19.1l1.7-1.7M17.4 6.6l1.7-1.7"/>',
  info: '<circle cx="12" cy="12" r="8.5"/><path d="M12 11v5.5M12 7.6v.2"/>',
  filter: '<path d="M4 5.5h16l-6.2 7.2v5.3l-3.6 2v-7.3z"/>',
  star: '<path d="M12 3.6l2.6 5.4 5.9.8-4.3 4.1 1 5.9-5.2-2.8-5.2 2.8 1-5.9-4.3-4.1 5.9-.8z"/>',
  usb: '<path d="M12 3v12M12 15l-3.5-3.5M12 15l3.5-3.5M7 7h10"/><circle cx="12" cy="19" r="1.6"/>',
  gauge: '<path d="M4.5 17a8 8 0 1 1 15 0"/><path d="M12 17l3.6-4.6"/>',
};

const NS = 'http://www.w3.org/2000/svg';

export function icon(name, size) {
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.7');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  if (size) {
    svg.style.width = `${size}px`;
    svg.style.height = `${size}px`;
  }
  svg.innerHTML = P[name] || P.info;
  return svg;
}

export function hasIcon(name) {
  return Object.prototype.hasOwnProperty.call(P, name);
}

/* 品牌标记：六边形星座 */
export function brandMark() {
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', '0 0 32 32');
  svg.setAttribute('fill', 'none');
  svg.innerHTML = `
    <circle cx="16" cy="16" r="13.4" stroke="#b8e4ff" stroke-width="1.2" opacity="0.85"/>
    <circle cx="16" cy="16" r="13.4" stroke="#4f9bff" stroke-width="0.6" opacity="0.4" stroke-dasharray="2 5"/>
    <path d='M16 16 L16.00 7.80 L16.00 3.40 Z' fill='#7fd4ff' fill-opacity='0.3' stroke='#b8e4ff' stroke-width='0.7' stroke-opacity='0.55'/>
    <path d='M16 16 L20.10 8.90 L22.30 5.09 Z' fill='#7fd4ff' fill-opacity='0.3' stroke='#b8e4ff' stroke-width='0.7' stroke-opacity='0.55'/>
    <path d='M16 16 L23.10 11.90 L26.91 9.70 Z' fill='#7fd4ff' fill-opacity='0.3' stroke='#b8e4ff' stroke-width='0.7' stroke-opacity='0.55'/>
    <path d='M16 16 L24.20 16.00 L28.60 16.00 Z' fill='#7fd4ff' fill-opacity='0.3' stroke='#b8e4ff' stroke-width='0.7' stroke-opacity='0.55'/>
    <path d='M16 16 L23.10 20.10 L26.91 22.30 Z' fill='#7fd4ff' fill-opacity='0.3' stroke='#b8e4ff' stroke-width='0.7' stroke-opacity='0.55'/>
    <path d='M16 16 L20.10 23.10 L22.30 26.91 Z' fill='#7fd4ff' fill-opacity='0.3' stroke='#b8e4ff' stroke-width='0.7' stroke-opacity='0.55'/>
    <path d='M16 16 L16.00 24.20 L16.00 28.60 Z' fill='#7fd4ff' fill-opacity='0.3' stroke='#b8e4ff' stroke-width='0.7' stroke-opacity='0.55'/>
    <path d='M16 16 L11.90 23.10 L9.70 26.91 Z' fill='#7fd4ff' fill-opacity='0.3' stroke='#b8e4ff' stroke-width='0.7' stroke-opacity='0.55'/>
    <path d='M16 16 L8.90 20.10 L5.09 22.30 Z' fill='#7fd4ff' fill-opacity='0.3' stroke='#b8e4ff' stroke-width='0.7' stroke-opacity='0.55'/>
    <path d='M16 16 L7.80 16.00 L3.40 16.00 Z' fill='#7fd4ff' fill-opacity='0.3' stroke='#b8e4ff' stroke-width='0.7' stroke-opacity='0.55'/>
    <path d='M16 16 L8.90 11.90 L5.09 9.70 Z' fill='#7fd4ff' fill-opacity='0.3' stroke='#b8e4ff' stroke-width='0.7' stroke-opacity='0.55'/>
    <path d='M16 16 L11.90 8.90 L9.70 5.09 Z' fill='#7fd4ff' fill-opacity='0.3' stroke='#b8e4ff' stroke-width='0.7' stroke-opacity='0.55'/>
    <circle cx="16" cy="16" r="4" fill="#e8f6ff" fill-opacity="0.9" stroke="#f4faff" stroke-width="1"/>`;
  return svg;
}
