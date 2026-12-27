#!/usr/bin/env node
// Serve the Safari 27.2.1 ARW-only PoC over HTTPS (self-signed cert) and,
// for friction-free access, plain HTTP on the port below.
//
//   node server.js [port]        // default https 8093, http 8092 (port-1)
//
// Certificates live in certs/ and are generated on first run by
// generate_cert.py (python3)
'use strict';

const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');
const os = require('os');
const { execFileSync } = require('child_process');

const DIR = __dirname;
const PORT = parseInt(process.argv[2] || '8093', 10);
const CERTDIR = path.join(DIR, 'certs');
const CERT = path.join(CERTDIR, 'cert.pem');
const KEY = path.join(CERTDIR, 'key.pem');
const LOGF = path.join(DIR, 'server.log');

function log(line) {
    const t = new Date().toISOString().slice(11, 19);
    console.log(`${t} ${line}`);
    fs.appendFileSync(LOGF, `${t} ${line}\n`);
}

function lanIp() {
    for (const ifaces of Object.values(os.networkInterfaces()))
        for (const i of ifaces)
            if (i.family === 'IPv4' && !i.internal) return i.address;
    return '127.0.0.1';
}

function allIps() {
    const ips = [];
    for (const ifaces of Object.values(os.networkInterfaces()))
        for (const i of ifaces)
            if (i.family === 'IPv4' && !i.internal && !ips.includes(i.address)) ips.push(i.address);
    return ips;
}

function ensureCert() {
    if (fs.existsSync(CERT) && fs.existsSync(KEY)) return;
    log('generating self-signed certificate via generate_cert.py');
    for (const py of ['python3', 'python']) {
        try {
            execFileSync(py, [path.join(DIR, 'generate_cert.py')], { cwd: DIR, stdio: 'inherit' });
            return;
        } catch (e) {
            if (e.code !== 'ENOENT') throw e;   // python ran but failed
        }
    }
    throw new Error('python3 (or python) is required to generate certs/cert.pem');
}

ensureCert();

const FILES = {
    '/': [path.join(DIR, 'index.html'), 'text/html; charset=utf-8'],
    '/index.html': [path.join(DIR, 'index.html'), 'text/html; charset=utf-8'],
    '/ARW.js': [path.join(DIR, 'ARW.js'), 'text/javascript; charset=utf-8'],
    '/cert.pem': [CERT, 'application/x-x509-ca-cert'],
};

function handler(req, res) {
    const u = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    if (u.pathname === '/report' || u.pathname === '/hello') {
        log(`REPORT ${u.searchParams.get('id') || ''} ${u.searchParams.get('m') || 'hello'}`);
        res.writeHead(200, { 'Content-Type': 'text/plain', 'Content-Length': 2, 'Cache-Control': 'no-store' });
        res.end('ok');
        return;
    }
    // over plain http, inject the https port so the page can link to it
    if (!req.socket.encrypted && (u.pathname === '/' || u.pathname === '/index.html') &&
        (req.method === 'GET' || req.method === 'HEAD')) {
        const html = fs.readFileSync(path.join(DIR, 'index.html'), 'utf8')
            .replace('<body>', `<body><script>window.HTTPS_PORT=${PORT};</script>`);
        log(`REQ ${req.socket.remoteAddress} ${req.method} ${u.pathname} 200`);
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': Buffer.byteLength(html), 'Cache-Control': 'no-store' });
        res.end(req.method === 'HEAD' ? undefined : html);
        return;
    }
    const f = FILES[u.pathname];
    if (f && fs.existsSync(f[0]) && (req.method === 'GET' || req.method === 'HEAD')) {
        log(`REQ ${req.socket.remoteAddress} ${req.method} ${u.pathname} 200`);
        res.writeHead(200, { 'Content-Type': f[1], 'Content-Length': fs.statSync(f[0]).size, 'Cache-Control': 'no-store' });
        fs.createReadStream(f[0]).pipe(res);
        return;
    }
    log(`REQ ${req.socket.remoteAddress} ${req.method} ${u.pathname} 404`);
    res.writeHead(404, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' });
    res.end('not found');
}

const server = https.createServer({ cert: fs.readFileSync(CERT), key: fs.readFileSync(KEY) }, handler);
const serverHttp = http.createServer(handler);
serverHttp.on('clientError', (err, socket) => { try { socket.destroy(); } catch (_) { } });

// plaintext HTTP that hit the TLS port: answer on the raw socket with a
// single 301 to HTTPS (Safari's silent http fallback). A client-side TLS
// alert (e.g. the phone rejecting our self-signed cert = the interstitial)
// is NOT plaintext — the socket must be left alone or Safari's retry after
// "visit website" breaks.
server.on('tlsClientError', (err, tlsSocket) => {
    const reason = (err && err.reason) || '';
    if (!/http request|wrong version number/.test(reason)) {
        log(`TLS-ABORT ${tlsSocket._parent ? tlsSocket._parent.remoteAddress : ''} ${reason || 'tls error'}`);
        try { tlsSocket.destroy(); } catch (_) { }
        return;
    }
    const raw = tlsSocket._parent || tlsSocket.socket || tlsSocket;
    const host = String(raw.localAddress || '').replace('::ffff:', '') || lanIp();
    log(`REQ ${raw.remoteAddress} http plaintext-on-TLS -> 301 https`);
    const body = 'use https';
    try {
        raw.write(`HTTP/1.1 301 Moved Permanently\r\nContent-Type: text/plain\r\nContent-Length: ${body.length}` +
            `\r\nLocation: https://${host}:${raw.localPort}/\r\nConnection: close\r\n\r\n${body}`);
        raw.end();
    } catch (e) {
        try { raw.destroy(); } catch (_) { }
    }
});

server.on('clientError', (err, socket) => log(`CONN-ERR ${socket.remoteAddress} ${err.message || err}`));

server.listen(PORT, '0.0.0.0', () => {
    log(`serving on 0.0.0.0:${PORT} (https; plaintext gets a 301 to https)`);
    const ips = allIps();
    for (const ip of ips) console.log(`phone:   open https://${ip}:${PORT}/  (accept the certificate warning — the JIT needs https)`);
    if (ips.length > 1) console.log('         (any of the addresses above works — use the one on your Wi-Fi subnet)');
});

// plain-HTTP companion (same pages, no certificate): try a few ports so an
// occupied one can't break the server. Anyone on the network can open it
// with zero cert friction; the page itself points to the https URL.
function listenHttp(cands) {
    if (!cands.length) { log('http listener: no free port found — https only'); return; }
    const p = cands[0];
    const onErr = (e) => {
        cleanup();
        if (e.code === 'EADDRINUSE') listenHttp(cands.slice(1));
        else log(`http listener error: ${e.code}`);
    };
    const onOk = () => {
        cleanup();
        log(`http (no cert) on 0.0.0.0:${p} — anyone on the network can open http://<ip>:${p}/`);
    };
    const cleanup = () => { serverHttp.off('error', onErr); serverHttp.off('listening', onOk); };
    serverHttp.on('error', onErr);
    serverHttp.on('listening', onOk);
    serverHttp.listen(p, '0.0.0.0');
}
listenHttp([PORT - 1, PORT + 1, PORT + 2]);
