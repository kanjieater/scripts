// @name         RetroArch SwanStation JIT Hooker
// @version      1.0.0 4d309c0
// @author       kanjieater
// @description  windows (x64)

if (module.parent === null) {
    throw "I'm not a text hooker!";
}

console.warn('[Compatibility]');
console.warn('RetroArch SwanStation 1.0.0 4d309c0 (Windows x64)');

const CORE_NAME = 'swanstation_libretro.dll';
const CACHE_KEY = 'SWANSTATION_OFFSETS';
const RETRO_MEMORY_SYSTEM_RAM = 2;

const REG_NAMES = [
    'zero', 'at', 'v0', 'v1', 'a0', 'a1', 'a2', 'a3',
    't0', 't1', 't2', 't3', 't4', 't5', 't6', 't7',
    's0', 's1', 's2', 's3', 's4', 's5', 's6', 's7',
    't8', 't9', 'k0', 'k1', 'gp', 'sp', 'fp', 'ra',
];

function scanSingle(ranges, name, pattern) {
    const matches = [];
    for (const range of ranges) {
        matches.push(...Memory.scanSync(range.base, range.size, pattern));
    }
    if (matches.length !== 1) {
        throw new Error(`[libSwanStation] Expected 1 match for ${name}, found ${matches.length}`);
    }
    return matches[0].address;
}

function findFunctionStart(addr, lookback = 0x40) {
    const base = addr.sub(lookback);
    const bytes = new Uint8Array(ArrayBuffer.wrap(base, lookback));
    for (let i = lookback - 2; i >= 0; i--) {
        if (bytes[i] === 0xcc && bytes[i + 1] === 0xcc) {
            let start = i + 2;
            while (start < lookback && bytes[start] === 0xcc) start++;
            return base.add(start);
        }
    }
    throw new Error(`[libSwanStation] Couldn't find function prologue before ${addr}`);
}

function readRipRel(insnAddr, dispOffset, insnLen) {
    return insnAddr.add(insnLen).add(insnAddr.add(dispOffset).readS32());
}

let getMemoryData = null;
let getMemorySize = null;
let executeBlockStub = NULL;
let regsView = null;
let fastLookupTable = NULL;
let ramBase = NULL;
let ramMask = 0x1fffff;
let coreReady = false;

const operations = new Map();
const hookedHostAddrs = new Map();

function getRamBase() {
    if (ramBase.isNull() && getMemoryData !== null) {
        const base = getMemoryData(RETRO_MEMORY_SYSTEM_RAM);
        if (!base.isNull()) {
            ramBase = base;
            const size = getMemorySize(RETRO_MEMORY_SYSTEM_RAM).toNumber();
            if (size > 0 && (size & (size - 1)) === 0) {
                ramMask = size - 1;
            }
        }
    }
    return ramBase;
}

function asPsxPtr(guestAddr) {
    const addr = guestAddr >>> 0;
    if (addr === 0) return NULL;
    const base = getRamBase();
    if (base.isNull()) return NULL;
    return base.add(addr & ramMask);
}

const context = {
    get mem() {
        return getRamBase();
    },
    pc() {
        return regsView[0x88 >>> 2];
    },
};

for (let i = 0; i < REG_NAMES.length; i++) {
    const accessor = (view) => {
        const val = regsView[i];
        return view ? view(val) : val;
    };
    context[REG_NAMES[i]] = accessor;
}
context.r0 = context.zero;
context.s8 = context.fp;

function attachBlock(guestPc, hostCode, forceReattach) {
    if (hostCode.isNull() || hostCode.equals(executeBlockStub)) return;
    const op = operations.get(guestPc);
    if (!op) return;

    const key = hostCode.toString();
    const existing = hookedHostAddrs.get(key);
    if (existing !== undefined) {
        if (!forceReattach && existing.guestPc === guestPc) return;
        const oldBp = existing.bp;
        if (typeof oldBp?.detach === 'function') {
            if (!forceReattach) oldBp.detach();
        } else if (oldBp && hostCode.readU8() === 0xcc) {
            Breakpoint.remove(oldBp);
        }
    }

    const thiz = Object.create(null);
    thiz.context = context;

    console.log('Attach PSX:', ptr(guestPc));
    const bp = Breakpoint.add(hostCode, () => {
        op.call(thiz);
    });
    hookedHostAddrs.set(key, { guestPc, bp });
}

function attachExisting(pc) {
    const page = fastLookupTable.add((pc >>> 16) * 8).readPointer();
    if (!page.isNull()) {
        const hostCode = page.add(uint64(pc).shl(1)).readPointer();
        attachBlock(pc, hostCode, false);
    }
}

function resolveOffsets(core) {
    const cached = sessionStorage.getItem(CACHE_KEY);
    if (cached && cached.size === core.size) {
        return cached;
    }

    const execRanges = core.enumerateRanges('r-x');

    // ExecuteBlock: loads CPU::g_state.cop0_regs.sr and CPU::g_state.regs.pc, then calls LookupBlock
    // "8b 0d 02 3f 2b 00 b2 01 8b 05 d2 3e 2b 00 d1 e9 83 e0 fc 83 e1 01 0b c8 e8" (1.0.0 4d309c0)
    const execMatch = scanSingle(
        execRanges,
        'ExecuteBlock',
        '8b 0d ?? ?? ?? ?? b2 01 8b 05 ?? ?? ?? ?? d1 e9 83 e0 fc 83 e1 01 0b c8 e8'
    );
    const execStub = findFunctionStart(execMatch);
    const regsPc = readRipRel(execMatch.add(8), 2, 6);

    // InsertBlockIntoPageTable(Block* block): masks block->pc & 0x1ffffffc, compares against 0x200000
    // "81 e1 fc ff ff 1f 81 f9 00 00 20 00" (1.0.0 4d309c0)
    const insertMatch = scanSingle(
        execRanges,
        'InsertBlockIntoPageTable',
        '81 e1 fc ff ff 1f 81 f9 00 00 20 00'
    );
    const insertFn = findFunctionStart(insertMatch);

    // LookupBlock: writes block->host_code into FastLookupTable[pc >> 16][(pc & ~3) << 1]
    // "83 e0 fc 48 39 35 b0 e5 44 03 74 1b 8b c8 8b d0 48 8d 05 63 e5 3c 03 48 c1 e9 10 48 8b 0c c8" (1.0.0 4d309c0)
    const fastLookupMatch = scanSingle(
        execRanges,
        'FastLookupTable',
        '83 e0 fc 48 39 ?? ?? ?? ?? ?? 74 ?? 8b ?? 8b ?? 48 8d 05 ?? ?? ?? ?? 48 c1 e9 10 48 8b 0c c8'
    );
    const fastLookup = readRipRel(fastLookupMatch.add(16), 3, 7);

    const offsets = {
        size: core.size,
        execStub: execStub.sub(core.base).toInt32(),
        regsBase: regsPc.sub(0x88).sub(core.base).toInt32(),
        insertBlock: insertFn.sub(core.base).toInt32(),
        fastLookup: fastLookup.sub(core.base).toInt32(),
    };
    sessionStorage.setItem(CACHE_KEY, offsets);
    return offsets;
}

function initCore(core) {
    if (coreReady) return;

    getMemoryData = new NativeFunction(core.getExportByName('retro_get_memory_data'), 'pointer', ['uint']);
    getMemorySize = new NativeFunction(core.getExportByName('retro_get_memory_size'), 'size_t', ['uint']);

    // Invalidate cached RAM pointer across game loads/unloads
    for (const sym of ['retro_load_game', 'retro_unload_game']) {
        const exp = core.findExportByName(sym);
        if (exp !== null) {
            Interceptor.attach(exp, {
                onLeave() {
                    ramBase = NULL;
                },
            });
        }
    }

    const offsets = resolveOffsets(core);
    executeBlockStub = core.base.add(offsets.execStub);
    regsView = new Uint32Array(ArrayBuffer.wrap(core.base.add(offsets.regsBase), 0x8c));
    fastLookupTable = core.base.add(offsets.fastLookup);

    Interceptor.attach(core.base.add(offsets.insertBlock), {
        onEnter(args) {
            const block = args[0];
            const guestPc = (block.readU32() & 0xfffffffc) >>> 0;
            if (!operations.has(guestPc)) return;
            attachBlock(guestPc, block.add(8).readPointer(), true);
        },
    });

    coreReady = true;
    console.log(`[libSwanStation] Attached to ${CORE_NAME}`);
    for (const pc of operations.keys()) {
        attachExisting(pc);
    }
}

const existingCore = Process.findModuleByName(CORE_NAME);
if (existingCore !== null) {
    initCore(existingCore);
} else {
    console.log(`[libSwanStation] Waiting for ${CORE_NAME}...`);
    const loadLib =
        Module.findExportByName('kernelbase.dll', 'LoadLibraryExW') ??
        Module.findExportByName('kernel32.dll', 'LoadLibraryExW');
    const listener = Interceptor.attach(loadLib, {
        onEnter(args) {
            if (args[0].isNull()) {
                this.isTarget = false;
                return;
            }
            const path = args[0].readUtf16String();
            this.isTarget = path !== null && path.toLowerCase().endsWith(CORE_NAME);
        },
        onLeave() {
            if (!this.isTarget || coreReady) return;
            const mod = Process.findModuleByName(CORE_NAME);
            if (mod !== null) {
                listener.detach();
                initCore(mod);
            }
        },
    });
}

function setHook(hooks) {
    for (const [key, fn] of Object.entries(hooks)) {
        const pc = (Number(key) & 0xfffffffc) >>> 0;
        operations.set(pc, fn);
        if (coreReady) {
            attachExisting(pc);
        }
    }
}

module.exports = exports = {
    setHook,
    asPsxPtr,
};
