// ==UserScript==
// @name         [SLPS-25774] Tales of Fandom Vol. 2 (Luke Version)
// @version      0.1
// @author       kanjieater
// @description  PCSX2 x64
// ==/UserScript==

const { setHookEE, asRawPtr } = require('./libPCSX2.js');

const sjis = new TextDecoder('shift_jis');
const outBuf = new Uint8Array(1024);
let lastText = '';

function decodeString(address, negated) {
    const view = new Uint8Array(ArrayBuffer.wrap(address, 1024));
    let len = 0;
    for (let i = 0; i < view.length; i++) {
        const raw = view[i];
        if (raw === 0) break;
        const b = negated ? (-raw) & 0xff : raw;
        if (((b >= 0x81 && b <= 0x9f) || (b >= 0xe0 && b <= 0xef)) && i + 1 < view.length && view[i + 1] !== 0) {
            const b2 = view[++i];
            outBuf[len++] = b;
            outBuf[len++] = negated ? (-b2) & 0xff : b2;
        } else if (b === 0xf0 && i + 1 < view.length && view[i + 1] !== 0) {
            const b2 = view[++i];
            if ((negated ? (-b2) & 0xff : b2) === 0x40) outBuf[len++] = 0x0a;
        } else {
            outBuf[len++] = b;
        }
    }
    if (len === 0) return '';

    return sjis
        .decode(outBuf.subarray(0, len))
        .replace(/^[ \u3000]+|[ \u3000]+$/gm, '')
        .trim();
}

const sendText = trans.send((s) => s, '200+');

function msgHandler() {
    const msgAddr = this.context.a0(asRawPtr);
    if (msgAddr.isNull()) return;
    const mem = this.context.mem.readPointer();
    const msg = mem.add(msgAddr);
    const nameAddr = msg.add(0x38).readU32();
    const textAddr = msg.add(0x3c).readU32();
    if (textAddr === 0) return;

    const speaker = nameAddr !== 0 ? decodeString(mem.add(nameAddr), true) : '';
    const body = decodeString(mem.add(textAddr), true);
    if (!body) return;

    const full = speaker ? `${speaker}\n${body}` : body;
    if (full === lastText) return;
    lastText = full;
    sendText(full);
}

function choiceHandler() {
    const addr = this.context.a2(asRawPtr);
    if (addr.isNull()) return;
    const text = decodeString(this.context.mem.readPointer().add(addr), true);
    if (text) {
        lastText = '';
        sendText(text);
    }
}

function bannerHandler() {
    const addr = this.context.a1(asRawPtr);
    if (addr.isNull()) return;
    const negated = !this.context.a2(asRawPtr).isNull();
    const text = decodeString(this.context.mem.readPointer().add(addr), negated);
    if (text) {
        lastText = '';
        sendText(text);
    }
}

setHookEE({
    0x142d20: msgHandler,    // dialogue / narration (startShow)
    0x142cb0: msgHandler,    // dialogue / narration (instantShow)
    0x142ce0: msgHandler,    // dialogue / narration (playVoice)
    0x142c40: choiceHandler, // choices
    0x142890: bannerHandler, // chapter / info banners
});
