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
  nexHEN: 'src/ps4/nexHEN.bin',
};
let selectedPayload = localStorage.getItem('ps4_payload_choice') || 'payload';

function normalizePayloadChoice(choice) {
  if (choice === 'arabic' || choice === 'nexHEN' || choice === 'payload') {
    return choice;
  }
  return 'payload';
}

function setPayloadChoice(choice) {
  const normalized = normalizePayloadChoice(choice);
  selectedPayload = normalized;
  try {
    localStorage.setItem('ps4_payload_choice', normalized);
  } catch (_) {}
  if (typeof logger !== 'undefined' && logger.info) {
    logger.info(`Selected PS4 payload: ${normalized.toUpperCase()} (${PAYLOAD_FILES[normalized]})`); } return normalized; }  function showPayloadSelector() { return new Promise((resolve) => { const existing = document.getElementById('ps4-payload-selector'); if (existing) existing.remove();  const currentChoice = normalizePayloadChoice(selectedPayload); const currentFile = `${currentChoice}.bin`;

    const box = document.createElement('div');
    box.id = 'ps4-payload-selector';
    box.style.cssText = [
      'position:fixed;inset:0;z-index:99999;background:rgba(10,12,18,0.92);',
      'display:flex;flex-direction:column;align-items:center;justify-content:center;',
      'gap:14px;color:#fff;font-family:sans-serif;text-align:center;padding:20px;',
    ].join('');

    box.innerHTML = `
      <h3 style="margin:0;font-size:20px;">اختر ملف التعديل لـ PS4</h3>
      <p style="margin:0;opacity:0.8;font-size:13px;">الاختيار الحالي: ${currentFile}</p>
      <div style="display:flex;gap:12px;flex-wrap:wrap;justify-content:center;">
        <button id="btn-choose-arabic" style="padding:12px 22px;font-size:15px;cursor:pointer;border:none;border-radius:8px;background:#2b6cb0;color:#fff;font-weight:bold;">
          arabic.bin
        </button>
        <button id="btn-choose-payload" style="padding:12px 22px;font-size:15px;cursor:pointer;border:none;border-
