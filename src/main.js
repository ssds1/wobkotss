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

/* ✅ يخلي الواجهة تختار payload يدوياً (ماكايشغلش payload.bin تلقائياً) */
function pickPayload(choice, fileName) {
  const file = fileName || (choice + ".bin");
  try {
    localStorage.setItem("ps4_payload_choice", choice);
    localStorage.setItem("ps4_payload_file", file);
    sessionStorage.setItem("ps4_payload_picked", "1");
  } catch (e) {}

  try {
    window.dispatchEvent(new CustomEvent("payload-choice-changed", {
      detail: { choice: choice, file: file }
    }));
  } catch (e) {}

  if (typeof logger !== "undefined" && logger.info) {
    logger.info("[OPT] Selected payload: " + file);
  }
}

/* ✅ الواجهة كاتقرا الملف المختار (ولا null إلا ما اختارش) */
window.getSelectedPayloadFile = function () {
  try {
    if (typeof sessionStorage !== "undefined" &&
        sessionStorage.getItem("ps4_payload_picked") === "1") {
      return localStorage.getItem("ps4_payload_file") || null;
    }
  } catch (e) {}
  return null;
};

async function main() {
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
}

logger.init();
main();
