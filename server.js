const express = require('express');
const cors = require('cors');
const net = require('net');
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { Buffer } = require('buffer');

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
        this.pkgInfo = null;
        this.iconData = null;
        this.pkgSize = 0;
        this.isProcessing = false; // Prevent multiple simultaneous connections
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

    extractIconFromPKG(pkgBuffer) {
        try {
            const fileSize = pkgBuffer.length;

            const magic = pkgBuffer.readUInt32BE(0);
            if (magic !== 0x7F434E54) {
                this.addLog("⚠️ Invalid PKG magic");
                return null;
            }

            const entryTableOffset = pkgBuffer.readUInt32BE(0x58);
            const entryCount = pkgBuffer.readUInt32BE(0x5C);

            let offset = entryTableOffset;
            let foundIcon = false;
            let iconOffset = 0;
            let iconSize = 0;

            for (let i = 0; i < entryCount; i++) {
                if (offset + 32 > fileSize) break;

                const id = pkgBuffer.readUInt32BE(offset);
                const dataSize = pkgBuffer.readUInt32BE(offset + 4);
                const dataOffset = pkgBuffer.readUInt32BE(offset + 8);

                if (id === 0x12 || id === 0x13) {
                    foundIcon = true;
                    iconOffset = dataOffset;
                    iconSize = dataSize;
                    break;
                }

                offset += 32;
            }

            if (!foundIcon) {
                this.addLog("⚠️ Icon not found in entry table, scanning...");
                return this.scanForImage(pkgBuffer, fileSize);
            }

            if (iconOffset + iconSize > fileSize) {
                this.addLog("⚠️ Icon offset out of bounds");
                return null;
            }

            const iconBuffer = pkgBuffer.slice(iconOffset, iconOffset + iconSize);

            const isPNG = iconBuffer[0] === 0x89 && iconBuffer[1] === 0x50 &&
                iconBuffer[2] === 0x4E && iconBuffer[3] === 0x47;
            const isJPEG = iconBuffer[0] === 0xFF && iconBuffer[1] === 0xD8;

            if (isPNG || isJPEG) {
                this.addLog(`✅ Icon extracted: ${iconSize} bytes (${isPNG ? 'PNG' : 'JPEG'})`);
                return {
                    data: iconBuffer,
                    size: iconSize,
                    type: isPNG ? 'png' : 'jpeg'
                };
            }

            this.addLog("⚠️ Icon data format unknown");
            return null;

        } catch (error) {
            this.addLog(`⚠️ Icon extraction error: ${error.message}`);
            return null;
        }
    }

    scanForImage(pkgBuffer, fileSize) {
        const searchLimit = Math.min(fileSize, 2 * 1024 * 1024);

        for (let i = 0x1000; i < searchLimit - 8; i++) {
            if (pkgBuffer[i] === 0x89 && pkgBuffer[i + 1] === 0x50 &&
                pkgBuffer[i + 2] === 0x4E && pkgBuffer[i + 3] === 0x47) {

                let pngEnd = i;
                for (let j = i + 8; j < Math.min(i + 1024 * 1024, fileSize - 8); j++) {
                    if (pkgBuffer[j] === 0x49 && pkgBuffer[j + 1] === 0x45 &&
                        pkgBuffer[j + 2] === 0x4E && pkgBuffer[j + 3] === 0x44) {
                        pngEnd = j + 8;
                        break;
                    }
                }

                const pngSize = pngEnd - i;
                if (pngSize > 100 && pngSize < 1024 * 1024) {
                    this.addLog(`✅ Found PNG via scan: ${pngSize} bytes`);
                    return {
                        data: pkgBuffer.slice(i, pngEnd),
                        size: pngSize,
                        type: 'png'
                    };
                }
            }

            if (pkgBuffer[i] === 0xFF && pkgBuffer[i + 1] === 0xD8 && pkgBuffer[i + 2] === 0xFF) {
                let jpegEnd = i;
                for (let j = i + 2; j < Math.min(i + 1024 * 1024, fileSize - 2); j++) {
                    if (pkgBuffer[j] === 0xFF && pkgBuffer[j + 1] === 0xD9) {
                        jpegEnd = j + 2;
                        break;
                    }
                }

                const jpegSize = jpegEnd - i;
                if (jpegSize > 100 && jpegSize < 1024 * 1024) {
                    this.addLog(`✅ Found JPEG via scan: ${jpegSize} bytes`);
                    return {
                        data: pkgBuffer.slice(i, jpegEnd),
                        size: jpegSize,
                        type: 'jpeg'
                    };
                }
            }
        }

        this.addLog("⚠️ No image found in PKG");
        return null;
    }

    extractFullPkgInfo(pkgBuffer) {
        try {
            const fileSize = pkgBuffer.length;

            const info = {
                title: '',
                contentId: '',
                titleId: '',
                category: 'gd',
                systemVer: '01.00',
                version: '01.00',
                appType: '',
                parentalLevel: '0',
                attribute: '0',
                bgftType: 'gd',
                contentType: 'Game',
                devFlag: '0',
                downloadDataSize: '0',
                fsType: '0',
                klicensee: '',
                parentalLevelAge: '0',
                playTogetherFlag: '0',
                primaryFlag: '0',
                realId: '',
                skuFlag: '0',
                subTitle: '',
                thumbnail: '',
                uiCategory: 'default',
                filesize: fileSize,
                filesizeMB: (fileSize / (1024 * 1024)).toFixed(2)
            };

            let sfoOffset = -1;
            const searchLimit = Math.min(pkgBuffer.length - 4, 0x100000);

            for (let i = 0; i < searchLimit; i++) {
                if (pkgBuffer[i] === 0x00 && pkgBuffer[i + 1] === 0x50 &&
                    pkgBuffer[i + 2] === 0x53 && pkgBuffer[i + 3] === 0x46) {
                    sfoOffset = i;
                    this.addLog("✅ Found param.sfo");
                    break;
                }
            }

            if (sfoOffset === -1) {
                this.addLog("⚠️ param.sfo not found, using fallback");
                return this.generateFallbackInfo(fileSize);
            }

            let offset = sfoOffset + 8;

            const keyTableStart = pkgBuffer.readUInt32LE(offset); offset += 4;
            const dataTableStart = pkgBuffer.readUInt32LE(offset); offset += 4;
            const entryCount = pkgBuffer.readUInt32LE(offset); offset += 4;

            this.addLog(`📋 Parsing ${entryCount} SFO entries...`);

            for (let i = 0; i < entryCount; i++) {
                const entryOffset = sfoOffset + 20 + (i * 16);
                if (entryOffset + 16 > pkgBuffer.length) break;

                const keyOffset = pkgBuffer.readUInt16LE(entryOffset);
                const dataFormat = pkgBuffer.readUInt16LE(entryOffset + 2);
                const dataLength = pkgBuffer.readUInt32LE(entryOffset + 4);
                const dataOffset = pkgBuffer.readUInt32LE(entryOffset + 12);

                const keyPos = sfoOffset + keyTableStart + keyOffset;
                let keyName = "";
                for (let j = 0; j < 100; j++) {
                    if (keyPos + j >= pkgBuffer.length) break;
                    const charCode = pkgBuffer[keyPos + j];
                    if (charCode === 0) break;
                    keyName += String.fromCharCode(charCode);
                }

                if (dataFormat === 0x0204 && dataLength > 0 && dataLength < 10000) {
                    const dataPos = sfoOffset + dataTableStart + dataOffset;
                    let value = "";

                    for (let j = 0; j < dataLength; j++) {
                        if (dataPos + j >= pkgBuffer.length) break;
                        const charCode = pkgBuffer[dataPos + j];
                        if (charCode === 0) break;
                        value += String.fromCharCode(charCode);
                    }

                    value = value.trim();
                    if (!value) continue;

                    info[keyName] = value;

                    switch (keyName) {
                        case "TITLE":
                            info.title = value;
                            break;
                        case "CONTENT_ID":
                            info.contentId = value;
                            break;
                        case "TITLE_ID":
                            info.titleId = value;
                            break;
                        case "CATEGORY":
                            info.category = value.toLowerCase();
                            info.bgftType = value.toLowerCase();
                            break;
                        case "SYSTEM_VER":
                        case "PS3_SYSTEM_VER":
                            info.systemVer = value;
                            break;
                        case "VERSION":
                            info.version = value;
                            break;
                    }
                } else if (dataFormat === 0x0404) {
                    const dataPos = sfoOffset + dataTableStart + dataOffset;
                    if (dataPos + 4 <= pkgBuffer.length) {
                        const intValue = pkgBuffer.readUInt32LE(dataPos);
                        info[keyName] = intValue.toString();
                    }
                }
            }

            if (info.category) {
                info.contentType = this.getContentType(info.category);
            }

            this.addLog(`✅ PKG Info extracted successfully`);
            this.addLog(`   Title: ${info.title || 'Unknown'}`);
            this.addLog(`   Content ID: ${info.contentId || 'Unknown'}`);
            this.addLog(`   Title ID: ${info.titleId || 'Unknown'}`);
            this.addLog(`   Category: ${info.category} (${info.contentType})`);

            return info;

        } catch (error) {
            this.addLog(`❌ PKG Info extraction error: ${error.message}`);
            return this.generateFallbackInfo(0);
        }
    }

    generateFallbackInfo(fileSize) {
        return {
            title: 'Unknown Package',
            contentId: `TEMP-${Date.now().toString(16).toUpperCase()}`,
            titleId: 'CUSA00000',
            category: 'gd',
            bgftType: 'gd',
            contentType: 'Game Digital Application',
            systemVer: '01.00',
            version: '01.00',
            filesize: fileSize,
            filesizeMB: (fileSize / (1024 * 1024)).toFixed(2)
        };
    }

    getContentType(category) {
        const categories = {
            'ac': 'Additional Content',
            'bd': 'Blu-ray Disc',
            'gc': 'Game Content',
            'gd': 'Game Digital Application',
            'gda': 'System Application',
            'gdc': 'Non-Game Big Application',
            'gdd': 'BG Application',
            'gde': 'Non-Game Mini App / Video Service Native App',
            'gdk': 'Video Service Web App',
            'gdl': 'PS Cloud Beta App',
            'gdo': 'PS2 Classic',
            'gp': 'Game Application Patch',
            'gpc': 'Non-Game Big App Patch',
            'gpd': 'BG Application Patch',
            'gpe': 'Non-Game Mini App Patch / Video Service Native App Patch',
            'gpk': 'Video Service Web App Patch',
            'gpl': 'PS Cloud Beta App Patch',
            'sd': 'Save Data',
            'theme': 'Theme',
            'avatar': 'Avatar',
            'demo': 'Demo'
        };

        return categories[category.toLowerCase()] || `Unknown (${category})`;
    }

    async downloadPkgHeader(pkgUrl) {
        return new Promise((resolve, reject) => {
            const protocol = pkgUrl.startsWith('https') ? https : http;
            const chunks = [];
            let downloaded = 0;
            const headerSize = 2 * 1024 * 1024;

            this.addLog("📥 Downloading PKG header for analysis...");

            const req = protocol.get(pkgUrl, (res) => {
                if (res.statusCode !== 200) {
                    return reject(new Error(`HTTP ${res.statusCode}`));
                }

                res.on('data', (chunk) => {
                    chunks.push(chunk);
                    downloaded += chunk.length;

                    if (downloaded >= headerSize) {
                        req.destroy();
                        const buffer = Buffer.concat(chunks);
                        this.addLog(`✅ Downloaded ${downloaded} bytes for analysis`);
                        resolve(buffer);
                    }
                });

                res.on('end', () => {
                    if (downloaded < headerSize) {
                        const buffer = Buffer.concat(chunks);
                        this.addLog(`✅ Downloaded complete file: ${downloaded} bytes`);
                        resolve(buffer);
                    }
                });

                res.on('error', (err) => {
                    reject(err);
                });
            });

            req.on('error', (err) => {
                reject(err);
            });

            req.setTimeout(30000, () => {
                req.destroy();
                reject(new Error('Download timeout'));
            });
        });
    }

    preparePayload() {
        const payloadPath = path.join(__dirname, 'payload.bin');
        if (!fs.existsSync(payloadPath)) {
            throw new Error("payload.bin missing from server folder");
        }

        const payload = fs.readFileSync(payloadPath);
        const placeholder = Buffer.from([0xB4, 0xB4, 0xB4, 0xB4, 0xB4, 0xB4]);
        const offset = payload.indexOf(placeholder);

        if (offset === -1) throw new Error("Placeholder 0xB4... not found in payload.bin");

        const ipBytes = Buffer.from(this.pcIp.split('.').map(Number));
        const portBytes = Buffer.alloc(2);
        portBytes.writeUInt16BE(this.callbackPort, 0);

        ipBytes.copy(payload, offset);
        portBytes.copy(payload, offset + 4);

        this.addLog(`✅ Payload patched: ${this.pcIp}:${this.callbackPort}`);
        return payload;
    }

    sendMetadataAndStream(socket) {
        if (this.isProcessing) {
            this.addLog("⚠️ Already processing, ignoring duplicate connection");
            socket.destroy();
            return;
        }

        this.isProcessing = true;

        try {
            const contentId = this.pkgInfo.contentId || 'UNKNOWN';
            const bgftType = this.pkgInfo.bgftType || 'gd';
            const title = this.pkgInfo.title || 'Unknown';
            const pkgUrl = this.currentPkgUrl;

            const urlData = Buffer.from(pkgUrl, 'utf-8');
            const nameData = Buffer.from(title, 'utf-8');
            const idData = Buffer.from(contentId, 'utf-8');
            const typeData = Buffer.from(bgftType, 'utf-8');

            let totalSize = 4 + 4 + urlData.length + 4 + nameData.length + 4 +
                idData.length + 4 + typeData.length + 8 + 4;

            let iconSize = 0;
            if (this.iconData && this.iconData.data) {
                iconSize = this.iconData.data.length;
                totalSize += iconSize;
            }

            const packet = Buffer.alloc(totalSize);
            let offset = 0;

            // Version (2 if icon present, 1 if not)
            const version = 1;
            packet.writeUInt32LE(version, offset); offset += 4;

            // URL
            packet.writeUInt32LE(urlData.length, offset); offset += 4;
            urlData.copy(packet, offset); offset += urlData.length;

            // Title
            packet.writeUInt32LE(nameData.length, offset); offset += 4;
            nameData.copy(packet, offset); offset += nameData.length;

            // Content ID
            packet.writeUInt32LE(idData.length, offset); offset += 4;
            idData.copy(packet, offset); offset += idData.length;

            // Type
            packet.writeUInt32LE(typeData.length, offset); offset += 4;
            typeData.copy(packet, offset); offset += typeData.length;

            // Size
            packet.writeBigUInt64LE(BigInt(this.pkgSize), offset); offset += 8;

            // Icon
            if (this.iconData && this.iconData.data) {
                packet.writeUInt32LE(iconSize, offset); offset += 4;
                this.iconData.data.copy(packet, offset);
                this.addLog(`🖼️ Icon included in metadata (${iconSize} bytes)`);
            } else {
                packet.writeUInt32LE(0, offset);
                this.addLog("ℹ️ No icon in metadata");
            }

            // Send metadata
            socket.write(packet);
            this.addLog(`✅ Metadata sent:`);
            this.addLog(`   Title: ${title}`);
            this.addLog(`   Content ID: ${contentId}`);
            this.addLog(`   Type: ${bgftType}`);
            this.addLog(`   Size: ${this.pkgSize} bytes`);

            // Start streaming immediately after metadata
            setTimeout(() => {
                if (socket.writable) {
                    this.streamPkgData(pkgUrl, socket);
                }
            }, 1000); // 1–2 seconds minimum

        } catch (err) {
            this.addLog(`❌ Metadata error: ${err.message}`);
            this.isProcessing = false;
            socket.destroy();
        }
    }

    startCallbackServer(pkgUrl, pkgSize) {
        if (this.callbackServer) {
            try {
                this.callbackServer.close();
            } catch (e) {
                // Ignore
            }
        }

        this.currentPkgUrl = pkgUrl;
        this.pkgSize = pkgSize;
        this.isProcessing = false;

        this.callbackServer = net.createServer((socket) => {
            this.addLog("✅ PS4 Connected!");
            this.callbackSocket = socket;
            this.callbackConnected = true;

            socket.on('error', (err) => {
                this.addLog(`❌ Socket error: ${err.message}`);
                this.callbackConnected = false;
                this.isProcessing = false;
            });

            socket.on('close', () => {
                this.addLog("🔌 PS4 disconnected");
                this.callbackConnected = false;
                this.isProcessing = false;
            });

            // Send metadata and start streaming immediately
            this.sendMetadataAndStream(socket);

        }).listen(this.callbackPort, () => {
            this.addLog(`✅ Callback server listening on port ${this.callbackPort}`);
        });

        this.callbackServer.on('error', (err) => {
            this.addLog(`❌ Callback server error: ${err.message}`);
        });
    }

    streamPkgData(pkgUrl, socket) {
        this.addLog("📤 Starting PKG stream...");

        const protocol = pkgUrl.startsWith('https') ? https : http;
        let sentBytes = 0;
        let lastReport = 0;

        protocol.get(pkgUrl, (res) => {
            if (res.statusCode !== 200) {
                this.addLog(`❌ HTTP Error: ${res.statusCode}`);
                this.isProcessing = false;
                return;
            }

            res.on('data', (chunk) => {
                if (socket.writable) {
                    try {
                        socket.write(chunk);
                        sentBytes += chunk.length;

                        if (sentBytes - lastReport >= 10 * 1024 * 1024) {
                            const progress = (sentBytes / this.pkgSize) * 100;
                            this.addLog(`📊 Progress: ${progress.toFixed(1)}% (${(sentBytes / (1024 * 1024)).toFixed(1)} MB)`);
                            lastReport = sentBytes;
                        }
                    } catch (err) {
                        this.addLog(`❌ Write error: ${err.message}`);
                        res.destroy();
                        this.isProcessing = false;
                    }
                } else {
                    this.addLog("🛑 Socket closed, stopping stream");
                    res.destroy();
                    this.isProcessing = false;
                }
            });

            res.on('end', () => {
                const progress = (sentBytes / this.pkgSize) * 100;
                this.addLog(`✅ Transfer complete: ${progress.toFixed(1)}% (${sentBytes} bytes)`);
                this.isProcessing = false;
            });

            res.on('error', (err) => {
                this.addLog(`❌ Stream error: ${err.message}`);
                this.isProcessing = false;
            });
        }).on('error', (err) => {
            this.addLog(`❌ HTTP request error: ${err.message}`);
            this.isProcessing = false;
        });
    }
}

const installer = new DualRequestInstaller();

// --- WEB ROUTES ---

app.post('/api/prepare-install', async (req, res) => {
    try {
        installer.installationLog = [];
        installer.addLog("🎮 DUAL REQUEST INSTALLER");
        installer.addLog("=".repeat(50));

        const { pkgUrl } = req.body;
        if (!pkgUrl) {
            return res.status(400).json({ error: "No URL provided" });
        }

        installer.addLog(`📦 PKG URL: ${pkgUrl}`);

        const protocol = pkgUrl.startsWith('https') ? https : http;

        installer.addLog("🔍 Checking PKG size...");
        const headReq = protocol.request(pkgUrl, { method: 'HEAD' }, async (headRes) => {
            const size = parseInt(headRes.headers['content-length']) || 0;

            if (size === 0) {
                installer.addLog("❌ Could not determine file size");
                return res.status(500).json({ error: "Cannot determine PKG size" });
            }

            installer.addLog(`✅ PKG Size: ${(size / (1024 * 1024)).toFixed(2)} MB`);

            try {
                const pkgHeader = await installer.downloadPkgHeader(pkgUrl);
                installer.pkgInfo = installer.extractFullPkgInfo(pkgHeader);
                installer.iconData = installer.extractIconFromPKG(pkgHeader);

                // Close any existing callback server
                if (installer.callbackServer) {
                    installer.callbackServer.close();
                }

                // Start fresh callback server
                installer.startCallbackServer(pkgUrl, size);

                const payload = installer.preparePayload();

                installer.addLog("✅ Ready to send payload to PS4");

                res.json({
                    payload: payload.toString('hex'),
                    pkgInfo: installer.pkgInfo,
                    hasIcon: !!installer.iconData,
                    log: installer.installationLog
                });

            } catch (err) {
                installer.addLog(`❌ Error: ${err.message}`);
                res.status(500).json({
                    error: err.message,
                    log: installer.installationLog
                });
            }
        });

        headReq.on('error', (e) => {
            installer.addLog(`❌ URL Unreachable: ${e.message}`);
            res.status(500).json({
                error: "URL Unreachable",
                log: installer.installationLog
            });
        });

        headReq.setTimeout(10000, () => {
            headReq.destroy();
            installer.addLog("❌ Connection timeout");
            res.status(500).json({
                error: "Connection timeout",
                log: installer.installationLog
            });
        });

        headReq.end();

    } catch (err) {
        console.error(err);
        installer.addLog(`❌ Fatal error: ${err.message}`);
        res.status(500).json({
            error: err.message,
            log: installer.installationLog
        });
    }
});

app.get('/api/status', (req, res) => {
    res.json({
        log: installer.installationLog,
        isConnected: installer.callbackConnected,
        pkgInfo: installer.pkgInfo,
        hasIcon: !!installer.iconData
    });
});

app.post('/api/cleanup', (req, res) => {
    installer.addLog("🧹 Cleaning up...");

    if (installer.callbackSocket) {
        try {
            installer.callbackSocket.destroy();
        } catch (e) { }
    }

    if (installer.callbackServer) {
        try {
            installer.callbackServer.close();
        } catch (e) { }
    }

    installer.callbackConnected = false;
    installer.isProcessing = false;
    installer.addLog("✅ Cleanup complete");

    res.json({
        success: true,
        log: installer.installationLog
    });
});

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, () => {
    console.log(`🚀 Server running on http://${installer.pcIp}:${PORT}`);
    console.log(`📁 Ready to install PKG files`);
});