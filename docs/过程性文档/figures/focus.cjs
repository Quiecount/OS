// README 的红框是独立的 SVG 元素。原 PNG 按字节嵌入，离线打开也能显示。
// 坐标按原图像素填写，依次为左、上、右、下。截图布局变化后应重新核对。
const fs = require('node:fs');
const path = require('node:path');

const scene = [1068, 720, 1739, 814];
const layouts = [
  [2250, 1224, {
    'dashboard-overview': [[1931, 424, 2183, 471]],
  }],
  [1825, 972, {
    'scene-syscall': [scene],
    'scene-cpu': [scene],
    'scene-io': [scene],
    'scene-mem': [scene],
    'scene-lock': [scene],
    'scene-net': [scene],
  }],
  [2184, 1266, {
    'dashboard-cpu-evidence': [[922, 350, 2085, 429], [952, 755, 1512, 791]],
    'dashboard-io-evidence': [[950, 530, 2078, 632], [921, 874, 1590, 1018]],
    'dashboard-io-latency': [[427, 171, 1945, 296], [1261, 783, 2087, 890]],
  }],
  [1536, 864, {
    'dashboard-independent': [[282, 383, 908, 456], [282, 561, 722, 606]],
    'dashboard-agent': [[475, 470, 1186, 610], [1210, 281, 1468, 406]],
  }],
  [1920, 710, {'mixed-trials': [[96, 285, 1850, 357]]}],
  [1920, 531, {'vm-cost': [[70, 380, 1847, 455]]}],
  [1920, 352, {'probe-changes': [[873, 103, 1007, 269], [1740, 103, 1858, 269]]}],
  [1920, 616, {'loaders-8h': [[804, 104, 912, 154], [1712, 118, 1861, 165]]}],
  [1920, 792, {'compare-throughput': [[93, 263, 1397, 361]]}],
];

const out = path.join(__dirname, 'focus');
fs.mkdirSync(out, {recursive: true});
for (const [width, height, entries] of layouts) {
  for (const [name, frames] of Object.entries(entries)) {
    const png = fs.readFileSync(path.join(__dirname, name + '.png'));
    const w = png.readUInt32BE(16), h = png.readUInt32BE(20);
    if (w !== width || h !== height) throw Error(name + ' 尺寸变化，请核对标注');
    const rects = frames.map(([x, y, right, bottom]) =>
      `  <rect x="${x}" y="${y}" width="${right-x}" height="${bottom-y}" rx="2"/>`);
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}">
<image width="${w}" height="${h}" xlink:href="data:image/png;base64,${png.toString('base64')}"/>
<g fill="none" stroke="#ff4d4f" stroke-width="${Math.round(w/325)}">
${rects.join('\n')}
</g>
</svg>
`;
    fs.writeFileSync(path.join(out, name + '.svg'), svg);
  }
}
