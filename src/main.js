const logger = {
  verbose: true, // enable for debug logs

  init() {
    this.console = document.getElementById('console');
  },
  info(msg) {
    this.log('[+]', `${msg}`);
  },
  error(msg) {
    this.log('[-]', `${msg}`);
  },
  debug(msg) {
    if (this.verbose) this.log('[*]', `${msg}`);
  },
  log(prefix, msg) {
    if (!this.console) return;

    this.console.append(`${prefix} ${String(msg).replace(/\n/g, `\n${prefix} `)}\n`);
    this.console.scrollTop = this.console.scrollHeight;
  },
};

function getSelectedPayloadChoice() {
  try {
    const val = localStorage.getItem('ps4_payload_choice');
    return val === 'arabic' ? 'arabic' : 'payload';
  } catch (e) {
    return 'payload';
  }
}

function getSelectedPayloadFile() {
  return getSelectedPayloadChoice() === 'arabic' ? 'arabic.bin' : 'payload.bin';
}

window.getSelectedPayloadChoice = getSelectedPayloadChoice;
window.getSelectedPayloadFile = getSelectedPayloadFile;
window.setPayloadChoice = function (choice) {
  const normalized = choice === 'arabic' ? 'arabic' : 'payload';
  try {
    localStorage.setItem('ps4_payload_choice', normalized);
  } catch (e) {}
  logger.info(`Active payload set to: ${normalized === 'arabic' ? 'arabic.bin' : 'payload.bin'}`);
};

window.addEventListener('payload-choice-changed', (e) => {
  const file = e && e.detail && e.detail.file ? e.detail.file : getSelectedPayloadFile();
  logger.debug(`Payload switch event received -> ${file}`);
});

window.onerror = function (message, source, line, column, error) {
  let msg = message;

  if (error && error.stack) {
    msg += `\n${error.stack}`;
  } else {
    msg += `\n@${source}:${line}:${column}`;
  }

  logger.error(msg);
  return true;
};

window.onunhandledrejection = function (event) {
  const err = event.reason;

  let msg = err && err.message ? err.message : String(err);

  if (err && err.stack) {
    msg += `\n${err.stack}`;
  }

  logger.error(msg);
};

function load_script(src) {
  return new Promise((resolve, reject) => {
    const script = document.createElement('script');
    script.src = src;
    script.onload = resolve;
    script.onerror = () => {
      reject(new Error(`Failed to load script: ${src}`));
    };
    document.head.appendChild(script);
  });
}

async function load_file(src) {
  const res = await fetch(src);

  if (!res.ok) {
    throw new Error(`HTTP ${res.status}: ${src}`);
  }

  const buf = await res.arrayBuffer();
  return new Uint8Array(buf);
}

async function main() {
  logger.info(`Selected payload on boot: ${getSelectedPayloadFile()}`);

  await load_script('src/misc.js');

  version.init();

  switch (version.console) {
    case 4:
      await load_script('src/ps4/impl.js');
      break;
    case 5:
      await load_script('src/ps5/impl.js');
      break;
    default:
      throw new Error(`Unsupported console ${version.console}`);
  }

  await load_script('src/userland.js');
  await userland_main();

  await load_script('src/kernel.js');
  await kernel_main();

  fetch('http://127.0.0.1:9021/x?uri=' + encodeURIComponent('file:///data/payloads/pldmgr.elf'), { mode: 'no-cors' });
}

logger.init();
main();
