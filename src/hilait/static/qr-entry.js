// Source of vendor/qr.js (`npm run build`). QR codes are drawn in the browser, so a private link never leaves this page.
import qrcode from 'qrcode-generator';

const SVG = 'http://www.w3.org/2000/svg';

// A QR code for `text` as an SVG element: always dark on white, with the empty border that cameras need.
window.HilaitQR = (text, label) => {
  const code = qrcode(0, 'M');  // 0: the smallest size that fits
  code.addData(text);
  code.make();
  const count = code.getModuleCount(), border = 4, size = count + 2 * border;
  let path = '';
  for (let row = 0; row < count; row++) {
    for (let column = 0; column < count; column++) {
      if (code.isDark(row, column)) path += `M${column + border} ${row + border}h1v1h-1z`;
    }
  }
  const make = (name, attributes) => {
    const element = document.createElementNS(SVG, name);
    for (const [key, value] of Object.entries(attributes)) element.setAttribute(key, value);
    return element;
  };
  const svg = make('svg', {viewBox: `0 0 ${size} ${size}`, role: 'img', 'aria-label': label, 'shape-rendering': 'crispEdges'});
  svg.append(make('rect', {width: size, height: size, fill: '#fff'}), make('path', {d: path, fill: '#000'}));
  return svg;
};
