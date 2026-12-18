import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const BACKEND_HOST = '127.0.0.1';
const BACKEND_PORT = Number(process.env.BACKEND_PORT || 8080);

function collectSourceFiles(dir, baseDir = dir, out = {}) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectSourceFiles(fullPath, baseDir, out);
    } else if (entry.name.endsWith('.ts') || entry.name.endsWith('.tsx')) {
      if (entry.name.endsWith('.d.ts')) continue;
      const rel = './' + path.relative(baseDir, fullPath).replace(/\\/g, '/').replace(/\.(tsx|ts)$/, '');
      const code = fs.readFileSync(fullPath, 'utf-8').replace(/import\s+['"][^'"]+\.css['"];?/g, '');
      const transpiled = ts.transpileModule(code, {
        compilerOptions: {
          module: ts.ModuleKind.CommonJS,
          target: ts.ScriptTarget.ES2020,
          jsx: ts.JsxEmit.React,
          esModuleInterop: true,
        },
        fileName: entry.name,
      });
      out[rel] = transpiled.outputText;
    }
  }
  return out;
}

function buildAppBundle() {
  const reactCode = fs.readFileSync(
    path.join(__dirname, 'node_modules/react/cjs/react.production.min.js'),
    'utf-8'
  );
  const schedulerCode = fs.readFileSync(
    path.join(__dirname, 'node_modules/scheduler/cjs/scheduler.production.min.js'),
    'utf-8'
  );
  const reactDomCode = fs.readFileSync(
    path.join(__dirname, 'node_modules/react-dom/cjs/react-dom.production.min.js'),
    'utf-8'
  );
  const lucideCode = fs.readFileSync(
    path.join(__dirname, 'node_modules/lucide-react/dist/cjs/lucide-react.js'),
    'utf-8'
  );

  const srcModules = collectSourceFiles(path.join(__dirname, 'src'));

  const chunks = [];
  chunks.push('(function() {');
  chunks.push('  const process = { env: { NODE_ENV: "production" } };');
  chunks.push('  const modules = {};');
  chunks.push('  const cache = {};');
  chunks.push('  function defineMod(id, fn) { modules[id] = fn; }');
  chunks.push(`
  function resolveId(fromId, req) {
    if (!req.startsWith('.')) return req;
    const fromParts = fromId.split('/');
    fromParts.pop();
    const reqParts = req.split('/');
    for (const p of reqParts) {
      if (p === '.' || p === '') continue;
      if (p === '..') fromParts.pop();
      else fromParts.push(p);
    }
    const joined = './' + fromParts.filter((p) => p !== '.').join('/');
    if (modules[joined]) return joined;
    if (modules[joined + '/index']) return joined + '/index';
    return joined;
  }
  function requireMod(fromId, req) {
    const id = resolveId(fromId, req);
    if (cache[id]) return cache[id].exports;
    if (!modules[id]) throw new Error('Module not found: ' + id + ' (from ' + fromId + ')');
    const mod = { exports: {} };
    cache[id] = mod;
    modules[id](mod, mod.exports, function(r) { return requireMod(id, r); });
    return mod.exports;
  }
  `);

  chunks.push(`defineMod('react', function(module, exports, require) {\n${reactCode}\n});`);
  chunks.push(`defineMod('scheduler', function(module, exports, require) {\n${schedulerCode}\n});`);
  chunks.push(`defineMod('react-dom', function(module, exports, require) {\n${reactDomCode}\n});`);
  chunks.push(`defineMod('react-dom/client', function(module, exports, require) {
    const ReactDOM = require('react-dom');
    exports.createRoot = ReactDOM.createRoot;
    exports.hydrateRoot = ReactDOM.hydrateRoot;
  });`);
  chunks.push(`defineMod('lucide-react', function(module, exports, require) {\n${lucideCode}\n});`);

  for (const [modId, jsCode] of Object.entries(srcModules)) {
    chunks.push(`defineMod(${JSON.stringify(modId)}, function(module, exports, require) {\n${jsCode}\n});`);
  }

  chunks.push(`  requireMod('./root', './main');`);
  chunks.push('})();');
  return chunks.join('\n');
}

const BUILD_VERSION = Date.now();
const INDEX_HTML = `<!doctype html>
<html lang="th" style="color-scheme: light;">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
    <title>SentinelAI — AI-Assisted Security Alert Analysis & Rule-Based Risk Prioritization</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Fira+Code:wght@400;500;600;700&family=Inter:wght@400;500;600;700;800&family=Noto+Sans+Thai:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <script src="https://cdn.tailwindcss.com"></script>
    <script>
      tailwind.config = {
        darkMode: 'class',
        theme: {
          extend: {
            fontFamily: {
              sans: ['Inter', 'Noto Sans Thai', 'system-ui', 'sans-serif'],
              mono: ['Fira Code', 'Consolas', 'monospace'],
            },
            maxWidth: {
              '9xl': '96rem',
            },
          },
        },
      };
    </script>
    <style>
      :root {
        --sylva-ease: cubic-bezier(0.22, 1, 0.36, 1);
        --color-primary: #1e40af;
        --color-primary-hover: #1d4ed8;
        --color-surface-light: #ffffff;
        --color-canvas-light: #f8fafc;
        --color-border-light: #e2e8f0;
        --color-surface-dark: #111827;
        --color-canvas-dark: #090d16;
        --color-border-dark: rgba(148, 163, 184, 0.16);
      }
      body {
        font-family: 'Inter', 'Noto Sans Thai', system-ui, sans-serif;
        overflow-x: clip;
        -webkit-overflow-scrolling: touch;
        overscroll-behavior-y: none;
        font-feature-settings: "cv02", "cv03", "cv04", "cv11";
      }
      .tabular-nums {
        font-variant-numeric: tabular-nums;
      }
      button, a {
        -webkit-tap-highlight-color: transparent;
      }
      button:focus-visible,
      a:focus-visible,
      input:focus-visible,
      select:focus-visible,
      textarea:focus-visible {
        outline: 2px solid #2563eb !important;
        outline-offset: 2px;
      }
      @media (prefers-reduced-motion: reduce) {
        *, *::before, *::after {
          animation-duration: 0.01ms !important;
          animation-iteration-count: 1 !important;
          transition-duration: 0.01ms !important;
          scroll-behavior: auto !important;
        }
      }
      @media (min-width: 1024px) {
        body {
          overflow: hidden;
        }
      }

      /* Mobile GPU Stability */
      @media (max-width: 1023px) {
        .theme-bg-dark {
          background-color: #090d16 !important;
        }
        .theme-bg-light {
          background-color: #f8fafc !important;
        }
        .sylva-glass-card {
          transition: none !important;
        }
      }

      /* Minimal Swiss Operations Canvas (Clean, non-distracting enterprise surfaces) */
      .theme-bg-dark {
        background-color: #090d16;
      }

      .theme-bg-light {
        background-color: #f8fafc;
      }

      /* App Shell & Elevated Swiss Cards */
      .sylva-shell {
        background: #0d1320;
        border: 1px solid rgba(148, 163, 184, 0.14);
        box-shadow: 0 4px 24px -4px rgba(0, 0, 0, 0.45);
      }
      html:not(.dark) .sylva-shell {
        background: #ffffff;
        border: 1px solid #e2e8f0;
        box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05), 0 8px 24px -8px rgba(15, 23, 42, 0.06);
      }

      .sylva-glass-card {
        background: #111827;
        border: 1px solid rgba(148, 163, 184, 0.16);
        border-radius: 12px !important;
        box-shadow: 0 1px 2px rgba(0, 0, 0, 0.25);
        transition: border-color 0.15s var(--sylva-ease), box-shadow 0.15s var(--sylva-ease);
      }
      .sylva-glass-card:hover {
        border-color: rgba(96, 165, 250, 0.32);
      }
      html:not(.dark) .sylva-glass-card {
        background: #ffffff;
        border: 1px solid #e2e8f0;
        border-radius: 12px !important;
        box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
      }
      html:not(.dark) .sylva-glass-card:hover {
        border-color: #cbd5e1;
        box-shadow: 0 2px 6px rgba(15, 23, 42, 0.05);
      }

      /* Primary Cobalt Action Tokens (#1e40af) while keeping semantic Emerald status badges intact */
      html:not(.dark) .bg-emerald-600,
      html:not(.dark) .hover\\:bg-emerald-600:hover,
      html:not(.dark) .bg-sky-600,
      html:not(.dark) .hover\\:bg-sky-600:hover {
        background-color: #1e40af !important;
      }
      html:not(.dark) .hover\\:bg-emerald-500:hover,
      html:not(.dark) .hover\\:bg-sky-500:hover {
        background-color: #1d4ed8 !important;
      }
      html:not(.dark) .border-emerald-500,
      html:not(.dark) .hover\\:border-emerald-500:hover,
      html:not(.dark) .focus\\:border-emerald-500:focus {
        border-color: #1e40af !important;
      }
      html:not(.dark) .border-emerald-500\\/40,
      html:not(.dark) .border-emerald-500\\/35 {
        border-color: #cbd5e1 !important;
      }

      /* Dark Mode Cobalt Primary Actions */
      html.dark .bg-emerald-600,
      html.dark .hover\\:bg-emerald-600:hover,
      html.dark .bg-sky-600,
      html.dark .hover\\:bg-sky-600:hover {
        background-color: #1e40af !important;
      }
      html.dark .hover\\:bg-emerald-500:hover,
      html.dark .hover\\:bg-sky-500:hover {
        background-color: #2563eb !important;
      }
      html.dark .border-emerald-500,
      html.dark .hover\\:border-emerald-500:hover,
      html.dark .focus\\:border-emerald-500:focus {
        border-color: #3b82f6 !important;
      }
      html.dark .border-emerald-500\\/40,
      html.dark .border-emerald-500\\/35 {
        border-color: rgba(148, 163, 184, 0.22) !important;
      }

      /* Ensure <select> options are always readable in both Dark and Light mode */
      select option {
        background-color: #0f172a;
        color: #f8fafc;
      }
      html:not(.dark) select option {
        background-color: #ffffff;
        color: #0f172a;
      }

      .sylva-transition {
        transition: background-color 0.25s var(--sylva-ease), border-color 0.25s var(--sylva-ease), color 0.25s var(--sylva-ease);
      }

      .no-scrollbar::-webkit-scrollbar { display: none; }
      .no-scrollbar { -ms-overflow-style: none; scrollbar-width: none; }
      ::-webkit-scrollbar { width: 6px; height: 6px; }
      ::-webkit-scrollbar-track { background: transparent; }
      ::-webkit-scrollbar-thumb { background: rgba(100, 116, 139, 0.35); border-radius: 9999px; }
    </style>
  </head>
  <body class="antialiased selection:bg-blue-700 selection:text-white">
    <div id="root"></div>
    <script src="./app.bundle.js?v=${BUILD_VERSION}"></script>
  </body>
</html>`;

const distDir = path.join(__dirname, 'dist');
const rootDir = path.resolve(__dirname, '..');
fs.mkdirSync(distDir, { recursive: true });
const builtBundle = buildAppBundle();
fs.writeFileSync(path.join(distDir, 'index.html'), INDEX_HTML, 'utf-8');
fs.writeFileSync(path.join(distDir, 'app.bundle.js'), builtBundle, 'utf-8');
// Also emit index.html, app.bundle.js, and .nojekyll at repo root for GitHub Pages (https://pumpkinjj23.github.io/SentinelAI/)
fs.writeFileSync(path.join(rootDir, 'index.html'), INDEX_HTML, 'utf-8');
fs.writeFileSync(path.join(rootDir, 'app.bundle.js'), builtBundle, 'utf-8');
fs.writeFileSync(path.join(rootDir, '.nojekyll'), '', 'utf-8');

if (process.argv.includes('--build-only')) {
  console.log('[SentinelAI] High-Contrast Frosted bundle written to dist/ successfully.');
  process.exit(0);
}

const server = http.createServer((req, res) => {
  const url = req.url || '/';

  if (url.startsWith('/api')) {
    const proxyReq = http.request(
      {
        hostname: BACKEND_HOST,
        port: BACKEND_PORT,
        path: url,
        method: req.method,
        headers: req.headers,
      },
      (proxyRes) => {
        res.writeHead(proxyRes.statusCode || 500, proxyRes.headers);
        proxyRes.pipe(res, { end: true });
      }
    );
    proxyReq.on('error', (err) => {
      res.writeHead(502, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          detail: `SentinelAI Backend API (http://127.0.0.1:${BACKEND_PORT}) ยังไม่ได้เปิดใช้งาน: ${err.message}`,
        })
      );
    });
    req.pipe(proxyReq, { end: true });
    return;
  }

  if (url.startsWith('/app.bundle.js')) {
    try {
      const bundle = buildAppBundle();
      res.writeHead(200, {
        'Content-Type': 'application/javascript; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(bundle);
    } catch (err) {
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(String(err));
    }
    return;
  }

  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(INDEX_HTML);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log('');
  console.log('  ====================================================================');
  console.log('  🛡️  SentinelAI — High-Contrast Frosted Glass SOC Server');
  console.log(`  ➜  Local URL:   http://localhost:${PORT}`);
  console.log(`  ➜  API Proxy:   http://${BACKEND_HOST}:${BACKEND_PORT}/api`);
  console.log('  ====================================================================');
  console.log('');
});
