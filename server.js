const express = require('express');
const cors = require('cors');
const net = require('net');
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const os = require('os');

const app = express();
const PORT = 3000;

app.use(cors());
app.use(express.json());

class DualRequestInstaller {
    constructor() {
        this.pcIp = this.getLocalIp();
        this.callbackPort = 9022;
        this.callbackConnected = false;
        this.callbackSocket = null;
        this.installationLog = [];
    }

    getLocalIp() {
        const interfaces = os.networkInterfaces();
        for (const name of Object.keys(interfaces)) {
            for (const iface of interfaces[name]) {
                if (iface.family === 'IPv4' && !iface.internal) return iface.address;
            }
        }
        return "127.0.0.1";
    }

    addLog(msg) {
        console.log(`[${new Date().toLocaleTimeString()}] ${msg}`);
        this.installationLog.push(msg);
    }

    // This is what the Web API calls
    preparePayload() {
        const payloadPath = path.join(__dirname, 'payload.bin');
        if (!fs.existsSync(payloadPath)) {
            throw new Error("payload.bin missing from server folder");
        }

        const payload = fs.readFileSync(payloadPath);
        const placeholder = Buffer.from([0xB4, 0xB4, 0xB4, 0xB4, 0xB4, 0xB4]);
        const offset = payload.indexOf(placeholder);

        if (offset === -1) throw new Error("Placeholder 0xB4... not found in payload.bin");

        // Patch with THIS server's IP
        const ipBytes = Buffer.from(this.pcIp.split('.').map(Number));
        const portBytes = Buffer.alloc(2);
        portBytes.writeUInt16BE(this.callbackPort, 0);

        ipBytes.copy(payload, offset);
        portBytes.copy(payload, offset + 4);

        return payload;
    }

    startCallbackServer(pkgUrl, pkgSize) {
        if (this.callbackServer) this.callbackServer.close();

        this.callbackServer = net.createServer((socket) => {
            this.addLog("✅ PS4 Connected! Starting stream...");
            this.callbackSocket = socket;

            // 1. Send Metadata
            const urlData = Buffer.from(pkgUrl);
            const packet = Buffer.alloc(4 + 4 + urlData.length + 200); // Buffer room
            let offset = 0;
            packet.writeUInt32LE(1, offset); offset += 4;
            packet.writeUInt32LE(urlData.length, offset); offset += 4;
            urlData.copy(packet, offset);
            socket.write(packet);

            // 2. Stream Data
            const protocol = pkgUrl.startsWith('https') ? https : http;
            protocol.get(pkgUrl, (res) => {
                res.on('data', (chunk) => {
                    if (socket.writable) socket.write(chunk);
                });
            });
        }).listen(this.callbackPort);
    }
}

const installer = new DualRequestInstaller();

// --- WEB ROUTES ---

app.post('/api/prepare-install', async (req, res) => {
    try {
        const { pkgUrl } = req.body;
        if (!pkgUrl) return res.status(400).json({ error: "No URL provided" });

        // Get file size first to verify link
        const protocol = pkgUrl.startsWith('https') ? https : http;
        const headReq = protocol.request(pkgUrl, { method: 'HEAD' }, (headRes) => {
            const size = headRes.headers['content-length'] || 0;

            // Start the background callback server waiting for the PS4
            installer.startCallbackServer(pkgUrl, size);

            // Generate the patched payload to send back to the browser
            const payload = installer.preparePayload();
            res.json({ payload: payload.toString('hex') });
        });

        headReq.on('error', (e) => res.status(500).json({ error: "URL Unreachable" }));
        headReq.end();

    } catch (err) {
        console.error(err);
        res.status(500).json({ error: err.message });
    }
});

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, '/public/index.html'));
});

app.listen(PORT, () => console.log(`🚀 Server on http://${installer.pcIp}:${PORT}`));