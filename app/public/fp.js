async function sha256Hex(s) {
  const enc = new TextEncoder().encode(s);
  const d = await crypto.subtle.digest("SHA-256", enc);
  return [...new Uint8Array(d)].map(b=>b.toString(16).padStart(2,"0")).join("");
}

function ordered(obj) {
  if (Array.isArray(obj)) return obj.map(ordered);
  if (obj && typeof obj === "object") {
    return Object.fromEntries(Object.keys(obj).sort().map(k => [k, ordered(obj[k])]));
  }
  return obj;
}

async function canvasFp() {
  try {
    const c = document.createElement("canvas");
    c.width = 240; c.height = 60;
    const g = c.getContext("2d");
    g.textBaseline = "top";
    g.font = "16px 'Arial'";
    g.fillStyle = "#f60"; g.fillRect(125, 1, 62, 20);
    g.fillStyle = "#069"; g.fillText("ƒp-canvas", 2, 15);
    g.strokeStyle = "#f00"; g.arc(120, 30, 10, 0, Math.PI*2); g.stroke();
    const data = c.toDataURL();
    return await sha256Hex(data);
  } catch { return null; }
}

async function webglInfo() {
  try {
    const c = document.createElement("canvas");
    const gl = c.getContext("webgl") || c.getContext("experimental-webgl");
    if (!gl) return {};
    const ext = gl.getExtension("WEBGL_debug_renderer_info");
    const vendor = ext ? gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR);
    const renderer = ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
    const exts = gl.getSupportedExtensions() || [];
    return { vendor, renderer, extensions: exts.sort() };
  } catch { return {}; }
}

async function audioFp() {
  try {
    const ac = new (window.OfflineAudioContext || window.webkitOfflineAudioContext)(1, 44100, 44100);
    const osc = ac.createOscillator(); osc.type = "triangle"; osc.frequency.value = 10000;
    const comp = ac.createDynamicsCompressor();
    osc.connect(comp); comp.connect(ac.destination); osc.start(0);
    const b = await ac.startRendering();
    let sum = 0; const ch = b.getChannelData(0);
    for (let i=0; i<ch.length; i+=100) sum += Math.abs(ch[i]);
    return await sha256Hex(String(sum));
  } catch { return null; }
}

// Coleta apenas sinais “estáveis” (sem rede/RTT/WebRTC/IP)
async function collectStableFingerprint() {
  const uaData = navigator.userAgentData ? await navigator.userAgentData.getHighEntropyValues(
    ["platform","platformVersion","architecture","model","uaFullVersion","fullVersionList"]
  ).catch(()=>null) : null;

  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || null;
  const lang = navigator.language || null;

  const scr = {
    w: screen.width, h: screen.height,
    aw: screen.availWidth, ah: screen.availHeight,
    cd: screen.colorDepth, pxr: window.devicePixelRatio || 1
  };

  const webgl = await webglInfo();
  const canvas = await canvasFp();
  const audio = await audioFp();

  const stable = ordered({
    uaData, tz, lang, scr, webgl, canvas, audio,
    platform: navigator.platform || null,
    mem: navigator.deviceMemory || null,
    hc: navigator.hardwareConcurrency || null
  });

  const device_hash = await sha256Hex(JSON.stringify(stable));
  return { device_hash, stable };
}

