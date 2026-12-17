/**
 * Project build script (`scripts/build.mjs`)
 *
 * Uses esbuild to bundle:
 *   1. Extension MV3 scripts -> dist/extension/ (ready for chrome://extensions or Playwright)
 *   2. Playwright evaluation harness -> dist/harness/
 *   3. Unit tests -> dist/tests/
 */

import * as esbuild from 'esbuild';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const rootDir = path.resolve(import.meta.dirname, '..');
const extSrcDir = path.join(rootDir, 'extension', 'src');
const extOutDir = path.join(rootDir, 'dist', 'extension');
const harnessDir = path.join(rootDir, 'harness');
const harnessOutDir = path.join(rootDir, 'dist', 'harness');
const testsDir = path.join(rootDir, 'tests');
const testsOutDir = path.join(rootDir, 'dist', 'tests');

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
}

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j += 1) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

/**
 * Generates a crisp shield-colored PNG icon without external image dependencies.
 */
function createSolidShieldPng(size) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const rowStride = 1 + size * 4;
  const raw = Buffer.alloc(rowStride * size);
  const cx = size / 2;
  const cy = size / 2;
  const outerR = size * 0.44;
  const innerR = size * 0.22;

  for (let y = 0; y < size; y += 1) {
    const rowStart = y * rowStride;
    raw[rowStart] = 0; // filter none
    for (let x = 0; x < size; x += 1) {
      const idx = rowStart + 1 + x * 4;
      const dx = x + 0.5 - cx;
      const dy = y + 0.5 - cy;
      const dist = Math.hypot(dx, dy);

      if (dist <= innerR) {
        // Inner emerald check core (#10b981)
        raw[idx] = 16;
        raw[idx + 1] = 185;
        raw[idx + 2] = 129;
        raw[idx + 3] = 255;
      } else if (dist <= outerR) {
        // Primary cobalt badge (#2563eb)
        raw[idx] = 37;
        raw[idx + 1] = 99;
        raw[idx + 2] = 235;
        raw[idx + 3] = 255;
      } else {
        // Transparent background
        raw[idx] = 0;
        raw[idx + 1] = 0;
        raw[idx + 2] = 0;
        raw[idx + 3] = 0;
      }
    }
  }

  const idat = zlib.deflateSync(raw);
  return Buffer.concat([
    sig,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', idat),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function generateIcons() {
  const srcIconsDir = path.join(rootDir, 'extension', 'icons');
  const outIconsDir = path.join(extOutDir, 'icons');
  ensureDir(srcIconsDir);
  ensureDir(outIconsDir);
  for (const size of [16, 48, 128]) {
    const png = createSolidShieldPng(size);
    fs.writeFileSync(path.join(srcIconsDir, `icon${size}.png`), png);
    fs.writeFileSync(path.join(outIconsDir, `icon${size}.png`), png);
  }
}

async function buildExtension() {
  ensureDir(extOutDir);
  generateIcons();

  const entries = [
    { in: path.join(extSrcDir, 'injected_proxy.ts'), out: path.join(extOutDir, 'injected_proxy.js'), format: 'iife' },
    { in: path.join(extSrcDir, 'content_script.ts'), out: path.join(extOutDir, 'content_script.js'), format: 'iife' },
    { in: path.join(extSrcDir, 'background.ts'), out: path.join(extOutDir, 'background.js'), format: 'esm' },
    { in: path.join(extSrcDir, 'popup.ts'), out: path.join(extOutDir, 'popup.js'), format: 'iife' },
  ];

  for (const item of entries) {
    await esbuild.build({
      entryPoints: [item.in],
      outfile: item.out,
      bundle: true,
      platform: 'browser',
      target: ['chrome114'],
      format: item.format,
      sourcemap: true,
      minify: false,
    });
  }

  for (const staticFile of ['manifest.json', 'popup.html', 'popup.css']) {
    fs.copyFileSync(
      path.join(rootDir, 'extension', staticFile),
      path.join(extOutDir, staticFile)
    );
  }
}

async function buildHarnessAndTests() {
  ensureDir(harnessOutDir);
  ensureDir(testsOutDir);

  const harnessFiles = fs
    .readdirSync(harnessDir)
    .filter((f) => f.endsWith('.ts'))
    .map((f) => path.join(harnessDir, f));

  if (harnessFiles.length > 0) {
    await esbuild.build({
      entryPoints: harnessFiles,
      outdir: harnessOutDir,
      bundle: true,
      platform: 'node',
      target: ['node20'],
      format: 'esm',
      packages: 'external',
      sourcemap: true,
    });
  }

  if (fs.existsSync(testsDir)) {
    const testFiles = fs
      .readdirSync(testsDir)
      .filter((f) => f.endsWith('.test.ts'))
      .map((f) => path.join(testsDir, f));

    if (testFiles.length > 0) {
      await esbuild.build({
        entryPoints: testFiles,
        outdir: testsOutDir,
        bundle: true,
        platform: 'node',
        target: ['node20'],
        format: 'esm',
        packages: 'external',
        sourcemap: true,
      });
    }
  }
}

await buildExtension();
await buildHarnessAndTests();
console.log('Build complete: dist/extension, dist/harness, dist/tests');
