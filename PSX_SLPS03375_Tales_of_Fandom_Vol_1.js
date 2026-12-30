// ==UserScript==
// @name         [SLPS-03375] Tales of Fandom Vol. 1 (Cless Version)
// @version      0.1
// @author       kanjieater
// @description  RetroArch (SwanStation) x64
// ==/UserScript==

const { setHook, asPsxPtr } = require('./libSwanStation.js');

let lastText = '';

setHook({
    0x80049e84: trans.send(handler, '200+'), // VRAM Shift-JIS text renderer
});

function handler() {
    const address = this.context.a0(asPsxPtr);
    if (address.isNull()) return null;

    const text = address
        .readShiftJisString()
        .replace(/^[ \u3000]+|[ \u3000]+$/gm, '')
        .trim();
    if (!text || text === lastText) return null;
    lastText = text;

    return text;
}
