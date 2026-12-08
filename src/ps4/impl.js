const MAIN_CORE = 7;
const syscalls = new Map();

const k_proc_pid = 0xb0;
const k_pipe_sigio = 0xd0;
const k_filedesc_sizeof = 8;
const k_filedesc_fdt_ofiles = 0;
const k_in6p_outputopts = 0x118;
const k_ip6po_rthdr = 0x68;
const k_ip6po_tclass = 0xb0;

const PAYLOAD_FILES = {
  arabic: 'src/ps4/arabic.bin',
  payload: 'src/ps4/payload.bin',
};
let selectedPayload = localStorage.getItem('ps4_payload_choice') || 'payload';

function setPayloadChoice(choice) {
  const normalized = choice === 'arabic' ? 'arabic' : 'payload';
  selectedPayload = normalized;
  try {
    localStorage.setItem('ps4_payload_choice', normalized);
  } catch (_) {}
  if (typeof logger !== 'undefined' && logger.info) {
    logger.info(`Selected PS4 payload: ${normalized.toUpperCase()} (${PAYLOAD_FILES[normalized]})`);
  }
  return normalized;
}

function showPayloadSelector() {
  return new Promise((resolve) => {
    const existing = document.getElementById('ps4-payload-selector');
    if (existing) existing.remove();

    const box = document.createElement('div');
    box.id = 'ps4-payload-selector';
    box.style.cssText = [
      'position:fixed;inset:0;z-index:99999;background:rgba(10,12,18,0.92);',
      'display:flex;flex-direction:column;align-items:center;justify-content:center;',
      'gap:14px;color:#fff;font-family:sans-serif;text-align:center;padding:20px;',
    ].join('');

    box.innerHTML = `
      <h3 style="margin:0;font-size:20px;">اختر ملف التعديل لـ PS4</h3>
      <p style="margin:0;opacity:0.8;font-size:13px;">الاختيار الحالي: ${selectedPayload === 'arabic' ? 'arabic.bin' : 'payload.bin'}</p>
      <div style="display:flex;gap:12px;flex-wrap:wrap;justify-content:center;">
        <button id="btn-choose-arabic" style="padding:12px 22px;font-size:15px;cursor:pointer;border:none;border-radius:8px;background:#2b6cb0;color:#fff;font-weight:bold;">
          arabic.bin
        </button>
        <button id="btn-choose-payload" style="padding:12px 22px;font-size:15px;cursor:pointer;border:none;border-radius:8px;background:#e5a910;color:#111;font-weight:bold;">
          payload.bin
        </button>
      </div>
    `;

    document.body.appendChild(box);

    document.getElementById('btn-choose-arabic').onclick = () => {
      const choice = setPayloadChoice('arabic');
      box.remove();
      resolve(choice);
    };

    document.getElementById('btn-choose-payload').onclick = () => {
      const choice = setPayloadChoice('payload');
      box.remove();
      resolve(choice);
    };
  });
}

function init_syscalls() {
  if (syscalls.size > 0) {
    logger.info(`Already found ${syscalls.size} syscalls !!`);
    return;
  }

  const size = 0x40000;
  const base = libkernel_base;
  const pattern = [0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, 0x49, 0x89, 0xca, 0x0f, 0x05];
  const pattern_end = pattern.length - 1;

  const u8 = new Uint8Array(ArrayBuffer.from(base, size));

  let i = 0;
  let match = 0;
  let offset = 0;
  while (offset < size) {
    const b = u8[offset];
    const c = pattern[i];

    if (b === c || c === 0xff) {
      if (i === 0) {
        match = offset;
      }

      i++;

      if (i === pattern_end) {
        const addr = base.add(match);
        const id = arw.view(addr).getInt32(3, true);

        syscalls.set(id, addr);

        i = 0;
      }
    } else {
      i = 0;
    }

    offset++;
  }

  logger.info(`Found ${syscalls.size} syscalls !!`);
}

function get_syscall(id) {
  if (!syscalls.has(id)) {
    throw new Error(`Unable to find syscall ${id} !!`);
  }

  return syscalls.get(id);
}

async function exploit(payloadChoice = null) {
  if (payloadChoice) {
    setPayloadChoice(payloadChoice);
  } else if (typeof document !== 'undefined' && document.body) {
    await showPayloadSelector();
  }

  if (version.major < 14 || (version.major === 14 && version.minor <= 2)) {
    await load_script('src/ps4/afterglow.js');
  } else {
    throw new Error(`${version} exploit is not supported !!`);
  }

  await exploit_main();
}

function make_pipe() {
  const pair_addr = mem.alloc(8);

  if (!fn.hasOwnProperty('pipe')) {
    fn.pipe = new NativeFunction(0x2a, 'number');
  }

  if (fn.pipe.invoke(pair_addr) === -1) {
    throw new SyscallError('Unable to create pipe !!');
  }

  const rp = arw.view(
