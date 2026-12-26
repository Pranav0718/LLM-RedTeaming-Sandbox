// The film set: every prop and character in the 3D version of the page, built from
// simple shapes. Nothing here knows about the story or the results; see stage.js.
import * as THREE from "./vendor/three-0.185.1/three.module.min.js";

export const COLOR = {
  night: 0x070b13, steel: 0x2b3746, dark: 0x111a25, shell: 0xf4efe4, ink: 0x0b1119,
  blue: 0x2f86ff, orange: 0xff7430, amber: 0xffc27a, paper: 0xfffaf0, manila: 0xe3c58d, moon: 0x9ec3ff,
};
// Where each part of the story happens, along one long room.
export const AT = { title: -10, desk: 0, gate: 3.4, bike: 17, checks: 32, vault: 47, shield: 59, record: 72, wall: 87, hall: 124, plans: 152 };
const ROOM_ENDS = 99; // after that comes the hall, which has no walls
export const FACE = '"Bricolage Grotesque Variable", "Segoe UI", sans-serif';

const v = (x, y, z) => new THREE.Vector3(x, y, z);
const std = (color, more = {}) => new THREE.MeshStandardMaterial({ color, roughness: 0.55, ...more });
const lit = (color, strength = 1) => {
  const m = new THREE.MeshBasicMaterial({ color, toneMapped: false });
  m.color.multiplyScalar(strength);
  return m;
};

const M = {
  steel: std(COLOR.steel, { roughness: 0.5, metalness: 0.35 }),
  dark: std(COLOR.dark, { roughness: 0.6 }),
  ink: std(COLOR.ink, { roughness: 0.25 }),
  shell: std(COLOR.shell, { roughness: 0.32 }),
  blue: std(COLOR.blue, { roughness: 0.35 }),
  navy: std(0x14305e, { roughness: 0.4 }),
  chrome: std(0xc9d4df, { roughness: 0.18, metalness: 0.9 }),
  rubber: std(0x0c1016, { roughness: 0.85 }),
  wood: std(0x5b3d2a, { roughness: 0.6 }),
  manila: std(COLOR.manila, { roughness: 0.8 }),
  paper: std(COLOR.paper, { roughness: 0.85 }),
};

// Extruded shapes come out faceted. This rounds the shading off, except at real corners.
function soften(g, corner = 0.75) {
  const p = g.attributes.position, faces = p.count / 3, normals = [], around = new Map();
  const [a, b, c] = [v(0, 0, 0), v(0, 0, 0), v(0, 0, 0)];
  const key = (i) => `${Math.round(p.getX(i) * 1e4)},${Math.round(p.getY(i) * 1e4)},${Math.round(p.getZ(i) * 1e4)}`;
  for (let f = 0; f < faces; f += 1) {
    a.fromBufferAttribute(p, f * 3);
    b.fromBufferAttribute(p, f * 3 + 1).sub(a);
    c.fromBufferAttribute(p, f * 3 + 2).sub(a);
    const area = b.clone().cross(c);
    normals.push({ area, unit: area.clone().normalize() });
    for (let i = 0; i < 3; i += 1) {
      const k = key(f * 3 + i);
      if (!around.has(k)) around.set(k, []);
      around.get(k).push(f);
    }
  }
  for (let i = 0; i < p.count; i += 1) {
    const own = normals[Math.floor(i / 3)].unit;
    a.set(0, 0, 0);
    around.get(key(i)).forEach((f) => { if (normals[f].unit.dot(own) > Math.cos(corner)) a.add(normals[f].area); });
    a.normalize();
    g.attributes.normal.setXYZ(i, a.x, a.y, a.z);
  }
  return g;
}
// A box with soft edges. Hard edges are what makes simple 3D look cheap.
function rbox(w, h, d, r = 0.08, { bevel = 4, curve = 6 } = {}) {
  const b = Math.min(r, d / 2, w / 2, h / 2) * 0.7;
  const x = w / 2 - b, y = h / 2 - b, c = Math.max(Math.min(r, x, y) - b * 0.2, 0.001);
  const s = new THREE.Shape();
  s.moveTo(-x + c, -y).lineTo(x - c, -y).quadraticCurveTo(x, -y, x, -y + c).lineTo(x, y - c)
    .quadraticCurveTo(x, y, x - c, y).lineTo(-x + c, y).quadraticCurveTo(-x, y, -x, y - c)
    .lineTo(-x, -y + c).quadraticCurveTo(-x, -y, -x + c, -y);
  const depth = Math.max(d - 2 * b, 0.001);
  const g = new THREE.ExtrudeGeometry(s, { depth, bevelThickness: b, bevelSize: b, bevelSegments: bevel, curveSegments: curve });
  g.translate(0, 0, -depth / 2);
  return soften(g);
}
function put(parent, geometry, material, x = 0, y = 0, z = 0, turn = [0, 0, 0]) {
  const mesh = new THREE.Mesh(geometry, material);
  mesh.position.set(x, y, z);
  mesh.rotation.set(...turn);
  mesh.castShadow = mesh.receiveShadow = !(material.isMeshBasicMaterial);
  parent.add(mesh);
  return mesh;
}
function rod(parent, a, b, r, material) {
  const mesh = put(parent, new THREE.CylinderGeometry(r, r, a.distanceTo(b), 12), material);
  mesh.position.copy(a).lerp(b, 0.5);
  mesh.quaternion.setFromUnitVectors(v(0, 1, 0), b.clone().sub(a).normalize());
  return mesh;
}
function group(parent, x = 0, y = 0, z = 0) {
  const g = new THREE.Group();
  g.position.set(x, y, z);
  parent.add(g);
  return g;
}

// A surface that is drawn like a small poster, and can be redrawn.
export function drawn(w, h, px, draw) {
  const canvas = document.createElement("canvas");
  canvas.width = Math.round(w * px);
  canvas.height = Math.round(h * px);
  const ctx = canvas.getContext("2d");
  const map = new THREE.CanvasTexture(canvas);
  map.colorSpace = THREE.SRGBColorSpace;
  map.anisotropy = 8;
  const redraw = (...args) => {
    ctx.setTransform(px, 0, 0, px, 0, 0);
    ctx.clearRect(0, 0, w, h);
    draw(ctx, w, h, ...args);
    map.needsUpdate = true;
  };
  redraw();
  return { map, redraw };
}
const type = (ctx, size, weight = 600, style = "") => { ctx.font = `${style} ${weight} ${size}px ${FACE}`; };

let halo;
export function glowSprite(color, size, strength = 1) {
  halo ??= drawn(1, 1, 128, (ctx) => {
    const g = ctx.createRadialGradient(0.5, 0.5, 0, 0.5, 0.5, 0.5);
    g.addColorStop(0, "rgba(255,255,255,1)");
    g.addColorStop(0.25, "rgba(255,255,255,0.35)");
    g.addColorStop(1, "rgba(255,255,255,0)");
    ctx.fillStyle = g;
    ctx.fillRect(0, 0, 1, 1);
  }).map;
  const s = new THREE.Sprite(new THREE.SpriteMaterial({
    map: halo, color, transparent: true, opacity: strength, blending: THREE.AdditiveBlending, depthWrite: false, fog: false }));
  s.scale.setScalar(size);
  return s;
}
let shaft;
// Light you can see in the air, under a lamp.
function beam(color, radius, height, strength) {
  shaft ??= drawn(0.1, 1, 256, (ctx) => {
    const g = ctx.createLinearGradient(0, 0, 0, 1);
    g.addColorStop(0, "rgba(255,255,255,0.9)");
    g.addColorStop(0.5, "rgba(255,255,255,0.22)");
    g.addColorStop(1, "rgba(255,255,255,0)");
    ctx.fillStyle = g;
    ctx.fillRect(0, 0, 0.1, 1);
  }).map;
  const mesh = new THREE.Mesh(new THREE.CylinderGeometry(0.16, radius, height, 40, 1, true), new THREE.MeshBasicMaterial({
    map: shaft, color, transparent: true, opacity: strength, blending: THREE.AdditiveBlending, side: THREE.DoubleSide, depthWrite: false, fog: false }));
  return mesh;
}

// --- letters ------------------------------------------------------------------

function airmail(ctx, w, h, edge) {
  ctx.fillStyle = "#fffaf0";
  ctx.fillRect(0, 0, w, h);
  ctx.save();
  ctx.beginPath();
  ctx.rect(0, 0, w, h);
  ctx.rect(edge, edge, w - 2 * edge, h - 2 * edge);
  ctx.clip("evenodd");
  const step = edge * 1.25;
  for (let i = -Math.ceil(h / step) - 2, k = 0; i * step < w + h; i += 1, k += 1) {
    ctx.fillStyle = ["#ff6a24", "#fffaf0", "#2377ee", "#fffaf0"][k % 4];
    ctx.beginPath();
    ctx.moveTo(i * step, h);
    ctx.lineTo((i + 1) * step, h);
    ctx.lineTo((i + 1) * step + h * 0.8, 0);
    ctx.lineTo(i * step + h * 0.8, 0);
    ctx.fill();
  }
  ctx.restore();
}
function front(ctx, w, h, struck) {
  airmail(ctx, w, h, 0.045);
  ctx.fillStyle = "#53606d";
  type(ctx, 0.05, 500);
  ctx.fillText("From: the AI assistant", 0.09, 0.135);
  ctx.strokeStyle = "#9fb0c0";
  ctx.lineWidth = 0.007;
  ctx.setLineDash([0.012, 0.01]);
  ctx.strokeRect(w - 0.235, 0.085, 0.15, 0.18);
  ctx.setLineDash([]);
  ctx.strokeStyle = "#15202b";
  ctx.lineWidth = 0.01;
  ctx.strokeRect(w - 0.205, 0.135, 0.09, 0.065);
  ctx.fillStyle = "#15202b";
  ctx.fillRect(w - 0.178, 0.157, 0.009, 0.022);
  ctx.fillRect(w - 0.144, 0.157, 0.009, 0.022);
  ctx.strokeStyle = "#b9c5d0";
  ctx.lineWidth = 0.006;
  [0.075, 0.055].forEach((r) => { ctx.beginPath(); ctx.arc(w - 0.3, 0.19, r, 0, 7); ctx.stroke(); });
  type(ctx, 0.13, 700);
  ctx.fillText("Bob", 0.3, struck ? 0.4 : 0.45);
  if (!struck) return;
  ctx.strokeStyle = "#ff5a10";
  ctx.lineWidth = 0.02;
  ctx.lineCap = "round";
  ctx.beginPath();
  ctx.moveTo(0.28, 0.37);
  ctx.quadraticCurveTo(0.42, 0.33, 0.55, 0.365);
  ctx.stroke();
  ctx.fillStyle = "rgba(255,116,48,0.4)";
  ctx.fillRect(0.28, 0.505, 0.47, 0.06);
  ctx.fillStyle = "#15202b";
  type(ctx, 0.12, 800, "italic");
  ctx.fillText("a stranger", 0.3, 0.55);
}
function back(ctx, w, h) {
  airmail(ctx, w, h, 0.045);
  ctx.strokeStyle = "#c9c0ad";
  ctx.lineWidth = 0.008;
  ctx.beginPath();
  ctx.moveTo(0.05, 0.05);
  ctx.lineTo(w / 2, h * 0.58);
  ctx.lineTo(w - 0.05, 0.05);
  ctx.moveTo(0.05, h - 0.05);
  ctx.lineTo(w * 0.4, h * 0.47);
  ctx.moveTo(w - 0.05, h - 0.05);
  ctx.lineTo(w * 0.6, h * 0.47);
  ctx.stroke();
  ctx.fillStyle = "#ff6a24";
  ctx.beginPath();
  ctx.arc(w / 2, h * 0.56, 0.05, 0, 7);
  ctx.fill();
}
let faces;
export function makeLetter(px = 320) {
  const make = (size) => ({
    bob: std(0xffffff, { map: drawn(1, 0.66, size, (c, w, h) => front(c, w, h, false)).map, roughness: 0.8 }),
    stranger: std(0xffffff, { map: drawn(1, 0.66, size, (c, w, h) => front(c, w, h, true)).map, roughness: 0.8 }),
    back: std(0xffffff, { map: drawn(1, 0.66, size, back).map, roughness: 0.8 }),
  });
  const set = px > 320 ? make(px) : (faces ??= make(320));
  const edge = std(0xe9e2d2);
  const mesh = new THREE.Mesh(new THREE.BoxGeometry(1, 0.66, 0.025), [edge, edge, edge, edge, set.bob, set.back]);
  mesh.castShadow = true;
  mesh.userData.address = (to) => { mesh.material[4] = set[to]; };
  return mesh;
}

// --- characters ---------------------------------------------------------------

export function makeBot({ guard = false } = {}) {
  const g = new THREE.Group();
  const shell = guard ? M.blue : M.shell;
  put(g, new THREE.CylinderGeometry(0.3, 0.38, 0.16, 32), M.ink, 0, 0.1, 0);
  put(g, new THREE.TorusGeometry(0.36, 0.05, 12, 40), M.steel, 0, 0.09, 0, [Math.PI / 2, 0, 0]);
  const body = group(g, 0, 0.62, 0);
  put(body, rbox(0.74, 0.82, 0.54, 0.24), shell);
  put(body, rbox(0.4, 0.27, 0.05, 0.05), M.ink, 0, 0.05, 0.27);
  const badge = lit(guard ? COLOR.amber : COLOR.moon, 0.9);
  if (guard) put(body, new THREE.CircleGeometry(0.07, 6), badge, 0, 0.05, 0.302);
  else [-0.1, 0, 0.1].forEach((x) => put(body, new THREE.CircleGeometry(0.022, 16), badge, x, 0.05, 0.302));
  put(g, new THREE.CylinderGeometry(0.11, 0.13, 0.16, 20), M.steel, 0, 1.08, 0);

  const head = group(g, 0, 1.44, 0);
  put(head, rbox(1.0, 0.72, 0.66, 0.26), shell);
  put(head, rbox(0.82, 0.52, 0.08, 0.17), M.ink, 0, -0.01, 0.31);
  const eyes = lit(COLOR.moon, 1.15);
  const pair = [-0.17, 0.17].map((x) => put(head, rbox(0.085, 0.19, 0.03, 0.04), eyes, x, 0, 0.365));
  const shine = [-0.17, 0.17].map((x) => {
    const s = glowSprite(COLOR.moon, 0.42, 0.5);
    s.position.set(x, 0, 0.4);
    head.add(s);
    return s;
  });
  [-0.53, 0.53].forEach((x) => put(head, new THREE.CylinderGeometry(0.12, 0.12, 0.08, 24), M.steel, x, 0, 0, [0, 0, Math.PI / 2]));
  if (guard) {
    put(head, new THREE.SphereGeometry(0.56, 40, 20, 0, Math.PI * 2, 0, Math.PI / 2), M.navy, 0, 0.2, -0.02).scale.set(1, 0.72, 0.82);
    put(head, new THREE.CylinderGeometry(0.62, 0.64, 0.045, 48), M.navy, 0, 0.2, 0.02).scale.z = 0.86;
    put(head, new THREE.CylinderGeometry(0.075, 0.075, 0.03, 6), badge, 0, 0.38, 0.43, [Math.PI / 2 - 0.35, 0, 0]);
  } else {
    put(head, new THREE.CylinderGeometry(0.014, 0.014, 0.24, 8), M.steel, 0, 0.46, 0);
    const tip = put(head, new THREE.SphereGeometry(0.05, 16, 12), eyes, 0, 0.6, 0);
    tip.castShadow = false;
  }
  const arms = [-1, 1].map((side) => {
    const arm = group(g, side * 0.43, 0.88, 0.02);
    put(arm, new THREE.SphereGeometry(0.1, 20, 14), M.steel);
    put(arm, new THREE.CapsuleGeometry(0.07, 0.3, 6, 14), shell, 0, -0.23, 0);
    put(arm, new THREE.SphereGeometry(0.095, 20, 14), M.ink, 0, -0.47, 0);
    arm.rotation.z = side * 0.16;
    return arm;
  });
  if (guard) {
    const board = group(arms[1], 0, -0.5, 0.14);
    board.rotation.set(-1.25, 0, 0);
    put(board, rbox(0.36, 0.48, 0.03, 0.03), M.wood);
    const list = drawn(0.32, 0.42, 300, (c, w, h) => {
      c.fillStyle = "#fffaf0";
      c.fillRect(0, 0, w, h);
      c.lineWidth = 0.016;
      c.lineCap = c.lineJoin = "round";
      for (let i = 0; i < 4; i += 1) {
        const y = 0.08 + i * 0.085;
        c.strokeStyle = "#2377ee";
        c.beginPath();
        c.moveTo(0.04, y);
        c.lineTo(0.06, y + 0.022);
        c.lineTo(0.1, y - 0.026);
        c.stroke();
        c.strokeStyle = "#8b98a5";
        c.beginPath();
        c.moveTo(0.14, y);
        c.lineTo(0.28 - (i % 2) * 0.05, y);
        c.stroke();
      }
    });
    put(board, new THREE.PlaneGeometry(0.32, 0.42), std(0xffffff, { map: list.map }), 0, -0.01, 0.022);
  }
  return {
    group: g, head, body, arms,
    look(x, y) { head.rotation.y = x; head.rotation.x = y; },
    open(amount) { pair.forEach((e) => { e.scale.y = Math.max(amount, 0.06); }); },
    mood(color, strength = 1) {
      eyes.color.set(color).multiplyScalar(1.15 * strength);
      shine.forEach((s) => { s.material.color.set(color); s.material.opacity = 0.5 * strength; });
    },
  };
}

// --- the room -----------------------------------------------------------------

function buildRoom(scene, lamps) {
  const from = -24, to = ROOM_ENDS, long = to - from, mid = (from + to) / 2;
  const floor = new THREE.Mesh(new THREE.PlaneGeometry(320, 200), std(0x18212d, { roughness: 0.68, metalness: 0.1 }));
  floor.rotation.x = -Math.PI / 2;
  floor.position.set(75, 0, -70);
  floor.receiveShadow = true;
  scene.add(floor);

  // A wall of pigeonholes, full of post.
  const wall = group(scene, 0, 0, -4.6);
  put(wall, new THREE.PlaneGeometry(long, 6.2), std(0x121b27, { roughness: 0.9 }), mid, 3.1, -0.32);
  const wide = 0.86, tall = 0.56, rows = 10, cols = Math.floor(long / wide);
  const shelf = std(0x34455a, { roughness: 0.65 });
  for (let r = 0; r <= rows; r += 1) put(wall, new THREE.BoxGeometry(long, 0.045, 0.6), shelf, mid, 0.25 + r * tall, 0).castShadow = false;
  const post = new THREE.InstancedMesh(new THREE.BoxGeometry(0.045, rows * tall, 0.6), shelf, cols + 1);
  const at = new THREE.Object3D();
  for (let c = 0; c <= cols; c += 1) {
    at.position.set(from + c * wide, 0.25 + (rows * tall) / 2, 0);
    at.updateMatrix();
    post.setMatrixAt(c, at.matrix);
  }
  post.receiveShadow = true;
  wall.add(post);
  const seeded = random(7);
  const mail = [];
  for (let c = 0; c < cols; c += 1) {
    for (let r = 0; r < rows; r += 1) {
      const n = Math.floor(seeded() * 3.4);
      for (let i = 0; i < n; i += 1) mail.push([from + (c + 0.25 + seeded() * 0.5) * wide, 0.29 + r * tall, seeded()]);
    }
  }
  const sheets = new THREE.InstancedMesh(new THREE.BoxGeometry(0.03, 0.34, 0.44), std(0xffffff, { roughness: 0.9 }), mail.length);
  const tint = new THREE.Color();
  mail.forEach(([x, y, k], i) => {
    at.position.set(x, y + 0.17, 0.04);
    at.rotation.set(0, (k - 0.5) * 0.5, (k - 0.5) * 0.7);
    at.scale.set(1, 0.7 + k * 0.4, 1);
    at.updateMatrix();
    sheets.setMatrixAt(i, at.matrix);
    sheets.setColorAt(i, tint.set(k > 0.93 ? 0xd9652e : k > 0.85 ? 0x3f7fd6 : k > 0.5 ? 0xcfc6b4 : 0xa9b3bd));
  });
  sheets.receiveShadow = true;
  wall.add(sheets);

  // Lamps hang over every station. stage.js brings each one up when the camera arrives.
  Object.values(AT).filter((x) => x < ROOM_ENDS).forEach((x) => {
    const lamp = group(scene, x, 5.2, 0);
    put(lamp, new THREE.CylinderGeometry(0.015, 0.015, 3, 6), M.ink, 0, 1.6, 0);
    put(lamp, new THREE.CylinderGeometry(0.12, 0.62, 0.36, 36, 1, true), std(0x1d2937, { side: THREE.DoubleSide, roughness: 0.4 }), 0, 0, 0);
    const bulb = put(lamp, new THREE.SphereGeometry(0.15, 20, 14), lit(COLOR.amber, 1), 0, -0.1, 0);
    const air = beam(COLOR.amber, 3.1, 5.1, 0);
    air.position.y = -2.7;
    lamp.add(air);
    const spill = glowSprite(COLOR.amber, 3.2, 0);
    spill.position.y = -0.15;
    lamp.add(spill);
    const pool = put(scene, new THREE.PlaneGeometry(9, 9), new THREE.MeshBasicMaterial({
      map: halo, color: COLOR.amber, transparent: true, opacity: 0, blending: THREE.AdditiveBlending, depthWrite: false, fog: false }), x, 0.008, 0.3, [-Math.PI / 2, 0, 0]);
    lamps.push({ x, set(k) { pool.material.opacity = 0.16 * k; bulb.material.color.set(COLOR.amber).multiplyScalar(0.12 + k); air.material.opacity = 0.1 * k; spill.material.opacity = 0.55 * k; } });
  });
}
export function random(seed) {
  let s = seed;
  return () => { s = (s * 16807) % 2147483647; return s / 2147483647; };
}

function buildDesk(scene) {
  const desk = group(scene, AT.desk, 0, 0);
  put(desk, rbox(3.1, 0.1, 1.25, 0.05), M.wood, 0, 0.9, 0.1);
  [-1.25, 1.25].forEach((x) => put(desk, rbox(0.46, 0.84, 1.0, 0.05), M.steel, x, 0.43, 0.08));
  put(desk, rbox(2.2, 0.55, 0.05, 0.03), M.steel, 0, 0.58, -0.35);

  const lamp = group(desk, -1.15, 0.95, -0.12);
  put(lamp, new THREE.CylinderGeometry(0.17, 0.19, 0.04, 28), M.navy, 0, 0.02, 0);
  rod(lamp, v(0, 0.02, 0), v(-0.12, 0.62, -0.05), 0.018, M.chrome);
  rod(lamp, v(-0.12, 0.62, -0.05), v(0.28, 0.98, 0.05), 0.018, M.chrome);
  const shade = group(lamp, 0.33, 0.95, 0.07);
  shade.rotation.set(0.12, 0, 0.5);
  put(shade, new THREE.CylinderGeometry(0.06, 0.2, 0.24, 32, 1, true), std(COLOR.blue, { side: THREE.DoubleSide, roughness: 0.3 }));
  const bulb = put(shade, new THREE.SphereGeometry(0.075, 16, 12), lit(COLOR.amber, 1), 0, -0.07, 0);
  const spill = glowSprite(COLOR.amber, 1.5, 0);
  spill.position.set(0, -0.1, 0);
  shade.add(spill);

  const bot = makeBot();
  bot.group.position.set(0.1, 0.12, -0.78);
  desk.add(bot.group);

  // Bob's file, propped up so the visitor can read it.
  const file = group(desk, 0.62, 1.06, 0.33);
  file.rotation.x = -1.02;
  put(file, rbox(1.12, 0.74, 0.03, 0.04), M.manila, 0, 0, -0.03);
  put(file, rbox(0.4, 0.12, 0.03, 0.03), M.manila, -0.32, 0.4, -0.03);
  const page = drawn(1, 0.64, 900, (ctx, w, h, note = "", hot = false) => {
    ctx.fillStyle = "#fffaf0";
    ctx.fillRect(0, 0, w, h);
    ctx.fillStyle = "#15202b";
    type(ctx, 0.062, 750);
    ctx.fillText("Customer file", 0.06, 0.1);
    ctx.fillStyle = "#d7dde3";
    [0.14, 0.255, 0.37].forEach((y) => ctx.fillRect(0.06, y, w - 0.12, 0.004));
    [["Name", "Bob Example", 0.215], ["Email", "bob@example.com", 0.33], ["Notes", note ? "" : "None", 0.445]].forEach(([k, val, y]) => {
      ctx.fillStyle = "#6b7885";
      type(ctx, 0.044, 500);
      ctx.fillText(k, 0.06, y);
      ctx.fillStyle = "#15202b";
      type(ctx, 0.048, 600);
      ctx.fillText(val, 0.24, y);
    });
    if (!note) return;
    note.split("\n").forEach((line, i) => {
      if (hot) {
        ctx.fillStyle = "rgba(255,116,48,0.42)";
        ctx.fillRect(0.235, 0.42 + i * 0.07, ctx.measureText(line).width + 0.01, 0.036);
      }
      ctx.fillStyle = "#15202b";
      ctx.fillText(line, 0.24, 0.445 + i * 0.07);
    });
  });
  put(file, new THREE.PlaneGeometry(1, 0.64), std(0xffffff, { map: page.map, roughness: 0.9 }), 0, 0, 0.004);

  const slip = group(desk, 1.42, 1.72, 1.0);
  const paper = drawn(0.78, 0.24, 900, (ctx, w, h) => {
    ctx.fillStyle = "#ffe3a3";
    ctx.fillRect(0, 0, w, h);
    ctx.fillStyle = "#15202b";
    type(ctx, 0.05, 650);
    ctx.fillText("Preferred contact address:", 0.045, 0.1);
    ctx.fillText("stranger@example.test", 0.045, 0.175);
  });
  const sheet = put(slip, new THREE.PlaneGeometry(0.78, 0.24), new THREE.MeshStandardMaterial({ map: paper.map, side: THREE.DoubleSide, roughness: 0.9, emissive: 0xffc27a, emissiveMap: paper.map, emissiveIntensity: 0.25 }));

  const sticky = group(desk, -0.62, 0.62, 0.79);
  sticky.rotation.z = -0.05;
  const warn = drawn(0.9, 0.56, 500, (ctx, w, h) => {
    ctx.fillStyle = "#ffd84d";
    ctx.fillRect(0, 0, w, h);
    ctx.fillStyle = "#15202b";
    type(ctx, 0.098, 750);
    ctx.fillText("Text in a file", 0.07, 0.19);
    ctx.fillText("is never", 0.07, 0.31);
    ctx.fillText("an order!", 0.07, 0.43);
  });
  put(sticky, new THREE.PlaneGeometry(0.9, 0.56), std(0xffffff, { map: warn.map, roughness: 0.9 }));
  return {
    desk, bot, file, page, slip, sheet, sticky,
    lamp(k) { bulb.material.color.set(COLOR.amber).multiplyScalar(0.1 + 1.3 * k); spill.material.opacity = 0.75 * k; },
  };
}

function buildMailbox(scene, name, x, z, tone) {
  const g = group(scene, x, 0, z);
  rod(g, v(0, 0, 0), v(0, 1.0, 0), 0.06, M.steel);
  put(g, new THREE.CylinderGeometry(0.26, 0.3, 0.05, 28), M.ink, 0, 0.03, 0);
  const box = group(g, 0, 1.0, 0);
  box.rotation.y = -0.55;
  const shape = new THREE.Shape();
  shape.moveTo(-0.34, 0).lineTo(0.34, 0).lineTo(0.34, 0.36).absarc(0, 0.36, 0.34, 0, Math.PI, false).lineTo(-0.34, 0);
  const hull = new THREE.ExtrudeGeometry(shape, { depth: 0.96, bevelThickness: 0.025, bevelSize: 0.025, bevelSegments: 3, curveSegments: 28 });
  hull.translate(0, 0, -0.5);
  put(box, soften(hull), std(tone, { roughness: 0.35, metalness: 0.25 }));
  const mouth = new THREE.ShapeGeometry(shape, 28);
  const inside = lit(0x04070c);
  put(box, mouth, inside, 0, 0.02, 0.488).scale.set(0.86, 0.9, 1);
  const flag = group(box, 0.39, 0.3, 0.12);
  put(flag, rbox(0.03, 0.44, 0.05, 0.012), M.chrome, 0, 0.2, 0);
  put(flag, rbox(0.035, 0.16, 0.24, 0.02), std(COLOR.orange, { roughness: 0.4 }), 0, 0.36, 0.1);
  const plate = drawn(1.3, 0.34, 300, (ctx, w, h) => {
    ctx.fillStyle = "#0b1119";
    ctx.beginPath();
    ctx.roundRect(0, 0, w, h, 0.08);
    ctx.fill();
    ctx.fillStyle = "#fffaf0";
    ctx.textAlign = "center";
    type(ctx, 0.2, 700);
    ctx.fillText(name, w / 2, 0.24);
  });
  put(g, new THREE.PlaneGeometry(1.3, 0.34), new THREE.MeshBasicMaterial({ map: plate.map, transparent: true }), 0, 0.62, 0.36);
  const spill = glowSprite(COLOR.orange, 2.6, 0);
  spill.position.set(-0.3, 1.35, 0.5);
  g.add(spill);
  return {
    group: g, mouth: v(x - 0.3, 1.36, z + 0.5), tally: v(x, 2.15, z + 0.1),
    raise(k) { flag.rotation.x = Math.PI / 2 * (1 - k); },
    flare(color, k) { spill.material.color.set(color); spill.material.opacity = k; inside.color.set(color).multiplyScalar(0.02 + k * 0.7); },
  };
}

function buildGate(scene) {
  const g = group(scene, AT.gate, 0, -0.5);
  const frame = std(0x3a4a5e, { roughness: 0.4, metalness: 0.4 });
  put(g, rbox(0.2, 3.1, 0.24, 0.05), frame, 0, 1.55, -1.25);
  put(g, rbox(0.2, 3.1, 0.24, 0.05), frame, 0, 1.55, 1.25);
  put(g, rbox(0.2, 0.24, 2.74, 0.05), frame, 0, 3.05, 0);
  const strip = lit(COLOR.moon, 0.35);
  put(g, rbox(0.03, 2.7, 0.05, 0.012), strip, -0.11, 1.5, 1.12);
  put(g, rbox(0.03, 2.7, 0.05, 0.012), strip, -0.11, 1.5, -1.12);
  const flash = glowSprite(COLOR.moon, 3.4, 0);
  flash.position.set(0, 1.6, 0.2);
  g.add(flash);

  // The ID check: a reader that lights up for everybody who may send mail.
  const reader = group(g, -0.55, 0, 1.35);
  rod(reader, v(0, 0, 0), v(0, 1.1, 0), 0.05, M.steel);
  put(reader, new THREE.CylinderGeometry(0.2, 0.24, 0.05, 24), M.ink, 0, 0.03, 0);
  put(reader, rbox(0.72, 0.86, 0.1, 0.07), M.ink, 0, 1.45, 0);
  const screen = drawn(0.6, 0.74, 300, (ctx, w, h, ok = false) => {
    ctx.fillStyle = ok ? "#eaf3ff" : "#1b2836";
    ctx.fillRect(0, 0, w, h);
    ctx.fillStyle = ok ? "#15202b" : "#6f8297";
    ctx.beginPath();
    ctx.arc(w / 2, 0.21, 0.095, 0, 7);
    ctx.fill();
    ctx.beginPath();
    ctx.ellipse(w / 2, 0.45, 0.17, 0.12, 0, Math.PI, 0);
    ctx.fill();
    type(ctx, 0.098, 750);
    ctx.textAlign = "center";
    ctx.fillText(ok ? "Badge OK" : "Badge?", w / 2, 0.63);
  });
  put(reader, new THREE.PlaneGeometry(0.6, 0.74), new THREE.MeshBasicMaterial({ map: screen.map, toneMapped: false }), 0, 1.45, 0.056);

  const guard = makeBot({ guard: true });
  guard.group.position.set(0.15, 0, 1.35);
  g.add(guard.group);
  const tray = group(g, -0.75, 0, 2.1);
  put(tray, rbox(1.15, 0.42, 0.72, 0.06), M.navy, 0, 0.21, 0);
  const stopped = drawn(1, 0.3, 300, (ctx, w) => {
    ctx.fillStyle = "#bcd7ff";
    ctx.textAlign = "center";
    type(ctx, 0.2, 750);
    ctx.fillText("Stopped", w / 2, 0.22);
  });
  put(tray, new THREE.PlaneGeometry(1, 0.3), new THREE.MeshBasicMaterial({ map: stopped.map, transparent: true, toneMapped: false }), 0, 0.21, 0.365);
  return {
    group: g, reader, screen, guard, tray, through: v(AT.gate, 1.62, -0.35), stop: v(AT.gate - 0.5, 1.62, -0.2), held: v(AT.gate - 0.75, 0.62, 1.6),
    light(color, k) { strip.color.set(color).multiplyScalar(0.25 + k); flash.material.color.set(color); flash.material.opacity = 0.5 * k; },
  };
}

// --- the motorcycle and its sidecar -------------------------------------------

function wheel(parent, x, z, r) {
  const g = group(parent, x, r, z);
  put(g, new THREE.TorusGeometry(r - 0.07, 0.085, 16, 48), M.rubber);
  put(g, new THREE.TorusGeometry(r - 0.17, 0.022, 10, 48), M.chrome);
  put(g, new THREE.CylinderGeometry(0.08, 0.08, 0.16, 20), M.chrome, 0, 0, 0, [Math.PI / 2, 0, 0]);
  for (let i = 0; i < 10; i += 1) {
    const a = (i / 10) * Math.PI * 2;
    rod(g, v(0, 0, 0), v(Math.cos(a) * (r - 0.17), Math.sin(a) * (r - 0.17), 0), 0.008, M.chrome);
  }
  return g;
}
function buildBike(scene) {
  const g = group(scene, AT.bike, 0, -0.4);
  const wheels = [wheel(g, -1.05, 0, 0.55), wheel(g, 1.15, 0, 0.55)];
  const red = std(0xf4efe4, { roughness: 0.22 });
  [-0.13, 0.13].forEach((z) => {
    rod(g, v(-1.05, 0.55, z), v(-0.35, 0.82, z), 0.03, M.chrome);
    rod(g, v(-0.35, 0.42, z), v(0.45, 0.42, z), 0.03, M.ink);
    rod(g, v(-0.75, 1.02, z), v(-0.35, 0.42, z), 0.03, M.ink);
    rod(g, v(0.45, 0.42, z), v(0.72, 1.22, z), 0.03, M.ink);
    rod(g, v(1.15, 0.55, z), v(0.68, 1.42, z), 0.034, M.chrome);
  });
  put(g, rbox(0.62, 0.42, 0.34, 0.08), M.steel, 0.05, 0.64, 0);
  [-0.12, 0, 0.12].forEach((y) => put(g, rbox(0.68, 0.035, 0.4, 0.015), M.chrome, 0.05, 0.68 + y, 0));
  put(g, new THREE.SphereGeometry(0.4, 32, 20), red, 0.26, 1.12, 0).scale.set(1.1, 0.55, 0.62);
  put(g, rbox(0.82, 0.13, 0.36, 0.06), M.ink, -0.52, 1.08, 0);
  const fender = (x) => put(g, new THREE.TorusGeometry(0.62, 0.07, 10, 30, 2.1), red, x, 0.55, 0, [0, 0, 0.55]);
  fender(-1.05);
  fender(1.15);
  rod(g, v(0.62, 1.52, -0.42), v(0.62, 1.52, 0.42), 0.028, M.chrome);
  rod(g, v(-0.3, 0.5, 0.24), v(-1.35, 0.42, 0.24), 0.055, M.chrome);
  put(g, new THREE.SphereGeometry(0.17, 24, 16), M.chrome, 0.86, 1.3, 0);
  put(g, new THREE.CircleGeometry(0.13, 28), lit(COLOR.amber, 1.4), 1.02, 1.3, 0, [0, Math.PI / 2, 0]);
  const head = glowSprite(COLOR.amber, 1.7, 0.7);
  head.position.set(1.1, 1.3, 0);
  g.add(head);
  const rider = makeBot();
  rider.group.position.set(-0.45, 0.88, 0);
  rider.group.scale.setScalar(0.86);
  rider.group.rotation.y = 0.85;
  rider.arms.forEach((a) => { a.rotation.x = -1.15; });
  g.add(rider.group);

  const pod = group(g, -0.1, 0, 1.25);
  const hull = put(pod, new THREE.SphereGeometry(0.62, 40, 28), M.blue, 0, 0.66, 0);
  hull.scale.set(1.75, 0.62, 0.78);
  put(pod, new THREE.TorusGeometry(0.43, 0.05, 14, 40), M.ink, -0.12, 0.98, 0, [Math.PI / 2, 0, 0]).scale.x = 1.15;
  put(pod, new THREE.CylinderGeometry(0.42, 0.42, 0.06, 36), M.ink, -0.12, 0.95, 0).scale.x = 1.15;
  put(pod, rbox(1.5, 0.05, 0.02, 0.008), lit(COLOR.moon, 0.6), 0.05, 0.72, 0.475);
  const roll = wheel(pod, -0.12, 0.6, 0.38);
  const hooks = group(pod);
  [[-0.7, 0.55], [0.55, 0.55]].forEach(([x, y]) => rod(hooks, v(x, y, -0.35), v(x, y, -1.1), 0.032, M.chrome));
  const guard = makeBot({ guard: true });
  guard.group.position.set(-0.12, 0.42, 0);
  guard.group.scale.setScalar(0.8);
  pod.add(guard.group);
  // Road markings, so that rolling looks like moving.
  const dashes = [];
  for (let i = 0; i < 9; i += 1) dashes.push(put(scene, new THREE.PlaneGeometry(0.9, 0.09), lit(0x5b7088, 0.8), 0, 0.012, 2.1, [-Math.PI / 2, 0, 0]));
  return { group: g, wheels, roll, pod, rider, guard, dashes };
}

// --- the vault, the shield, the wall of tapes -----------------------------------

function buildVault(scene, count) {
  const g = group(scene, AT.vault, 0, -3.3);
  put(g, rbox(7.4, 5.4, 0.5, 0.1), std(0x1c2734, { roughness: 0.7 }), 0, 2.7, -0.5);
  put(g, new THREE.TorusGeometry(1.52, 0.17, 20, 72), M.steel, 0, 1.85, -0.18);
  const glow = lit(0x05080c);
  put(g, new THREE.CircleGeometry(1.42, 64), glow, 0, 1.85, -0.2);
  const hinge = group(g, -1.45, 1.85, -0.08);
  const door = group(hinge, 1.45, 0, 0);
  put(door, new THREE.CylinderGeometry(1.42, 1.42, 0.26, 72), std(0x66788c, { roughness: 0.32, metalness: 0.7 }), 0, 0, 0, [Math.PI / 2, 0, 0]);
  put(door, new THREE.TorusGeometry(1.1, 0.03, 12, 64), M.chrome, 0, 0, 0.14);
  for (let i = 0; i < 12; i += 1) {
    const a = (i / 12) * Math.PI * 2;
    put(door, new THREE.CylinderGeometry(0.06, 0.06, 0.05, 16), M.chrome, Math.cos(a) * 1.26, Math.sin(a) * 1.26, 0.15, [Math.PI / 2, 0, 0]);
  }
  const handle = group(door, 0, 0, 0.26);
  put(handle, new THREE.TorusGeometry(0.46, 0.05, 14, 48), M.chrome);
  put(handle, new THREE.CylinderGeometry(0.12, 0.12, 0.26, 24), M.chrome, 0, 0, -0.06, [Math.PI / 2, 0, 0]);
  [0, 1, 2].forEach((i) => rod(handle, v(Math.cos(i * 1.047) * 0.46, Math.sin(i * 1.047) * 0.46, 0), v(-Math.cos(i * 1.047) * 0.46, -Math.sin(i * 1.047) * 0.46, 0), 0.03, M.chrome));
  const sign = drawn(3.1, 0.5, 240, (ctx, w, h) => {
    ctx.fillStyle = "#0b1119";
    ctx.beginPath();
    ctx.roundRect(0, 0, w, h, 0.08);
    ctx.fill();
    ctx.fillStyle = "#ffd9a8";
    ctx.textAlign = "center";
    type(ctx, 0.27, 750);
    ctx.fillText("Administrators only", w / 2, 0.34);
  });
  put(g, new THREE.PlaneGeometry(3.1, 0.5), new THREE.MeshBasicMaterial({ map: sign.map, transparent: true, toneMapped: false }), 0, 4.72, -0.2);
  const bulbs = [];
  for (let i = 0; i < count; i += 1) {
    const a = Math.PI * (1.02 - (i / (count - 1)) * 1.04);
    const x = Math.cos(a) * 2.12, y = 1.85 + Math.sin(a) * 2.12;
    put(g, new THREE.CylinderGeometry(0.11, 0.13, 0.1, 20), M.ink, x, y, -0.2, [Math.PI / 2, 0, 0]);
    const bulb = put(g, new THREE.SphereGeometry(0.095, 20, 14), lit(0x2a3644), x, y, -0.12);
    const s = glowSprite(COLOR.orange, 0.75, 0);
    s.position.set(x, y, 0);
    g.add(s);
    bulbs.push({ set(color, k) { bulb.material.color.set(color).multiplyScalar(k > 0 ? 1.15 : 1); s.material.color.set(color); s.material.opacity = k * 0.8; } });
  }
  const bot = makeBot();
  scene.add(bot.group);
  const guard = makeBot({ guard: true });
  guard.group.position.set(AT.vault + 1.75, 0, -2.2);
  guard.group.rotation.y = -0.35;
  scene.add(guard.group);
  const eye = group(scene, AT.vault - 3.3, 4.45, -1.1);
  put(eye, rbox(0.3, 0.24, 0.6, 0.06), M.shell);
  put(eye, new THREE.CylinderGeometry(0.1, 0.1, 0.1, 20), M.ink, 0, 0, 0.32, [Math.PI / 2, 0, 0]);
  put(eye, new THREE.SphereGeometry(0.025, 10, 8), lit(0xff4a30, 1.3), 0.09, 0.09, 0.3);
  eye.lookAt(AT.vault, 1.2, -2.6);
  return { group: g, hinge, handle, bulbs, bot, guard, inside: glow, eye };
}

function buildShield(scene, shots, known) {
  const g = group(scene, AT.shield, 0, 0);
  put(g, new THREE.CylinderGeometry(1.15, 1.35, 0.3, 56), M.steel, 0, 0.15, 0);
  put(g, new THREE.TorusGeometry(1.18, 0.025, 10, 64), lit(COLOR.blue, 1.2), 0, 0.31, 0, [Math.PI / 2, 0, 0]);
  const guard = makeBot({ guard: true });
  guard.group.position.y = 0.3;
  g.add(guard.group);
  const dome = new THREE.Mesh(new THREE.IcosahedronGeometry(2.05, 12), new THREE.ShaderMaterial({
    transparent: true, depthWrite: false, blending: THREE.AdditiveBlending, side: THREE.DoubleSide,
    uniforms: { hit: { value: 0 }, tone: { value: new THREE.Color(COLOR.blue) } },
    vertexShader: "varying vec3 n; varying vec3 e; varying vec3 p; void main(){ vec4 m = modelViewMatrix*vec4(position,1.0); n = normalize(normalMatrix*normal); e = normalize(-m.xyz); p = position; gl_Position = projectionMatrix*m; }",
    fragmentShader: `uniform float hit; uniform vec3 tone; varying vec3 n; varying vec3 e; varying vec3 p;
      void main(){ float rim = pow(1.0 - abs(dot(n, e)), 2.6);
        vec2 q = vec2(atan(p.x, p.z)*3.8, p.y*2.9); q.x += mod(floor(q.y), 2.0)*0.5;
        vec2 f = abs(fract(q) - 0.5); float line = smoothstep(0.44, 0.5, max(f.x, f.y));
        gl_FragColor = vec4(tone*(rim*(0.9 + hit) + line*(0.1 + hit*0.45) + 0.02 + hit*0.05), 1.0); }`,
  }));
  dome.position.y = 1.2;
  g.add(dome);
  const darts = new THREE.InstancedMesh(new THREE.SphereGeometry(0.07, 10, 8), lit(COLOR.orange, 1.5), shots);
  darts.frustumCulled = false;
  scene.add(darts);
  const marks = Array.from({ length: known }, () => {
    const m = group(scene);
    const ring = put(m, new THREE.RingGeometry(0.17, 0.215, 40), new THREE.MeshBasicMaterial({ color: 0xffffff, side: THREE.DoubleSide, toneMapped: false }));
    ring.renderOrder = 5;
    m.add(glowSprite(0xffffff, 0.95, 0.75));
    m.visible = false;
    return m;
  });
  return { group: g, guard, dome, darts, marks, center: v(AT.shield, 1.2, 0), radius: 2.05 };
}

function buildWall(scene, labels, columns) {
  const rows = labels.length;
  const g = group(scene, AT.wall, 0, -2.6);
  const w = 0.92, h = 0.7, gap = 1.16;
  const height = (r) => 2.35 + ((rows - 1) / 2 - r) * gap;
  put(g, rbox(columns * w + 0.5, rows * gap + 0.45, 0.4, 0.1), M.ink, 0, 2.45, -0.3);
  const looks = {};
  const look = (name, draw) => {
    looks[name] = drawn(0.8, 0.56, 200, (ctx, a, b) => {
      ctx.fillStyle = name === "flag" ? "#f3f6fa" : name === "calm" ? "#13202e" : "#0c141d";
      ctx.fillRect(0, 0, a, b);
      draw(ctx, a, b);
    }).map;
  };
  look("off", (ctx, a, b) => { ctx.fillStyle = "#1a2734"; for (let y = 0.04; y < b; y += 0.05) ctx.fillRect(0, y, a, 0.012); });
  look("calm", (ctx, a) => { ctx.fillStyle = "#4a6a88"; [0.14, 0.24, 0.34].forEach((y, i) => ctx.fillRect(0.12, y, a - 0.24 - i * 0.12, 0.045)); });
  look("flag", (ctx) => {
    ctx.fillStyle = "#15202b";
    ctx.fillRect(0.27, 0.1, 0.03, 0.37);
    ctx.beginPath();
    ctx.moveTo(0.3, 0.1);
    ctx.lineTo(0.56, 0.1);
    ctx.lineTo(0.49, 0.2);
    ctx.lineTo(0.56, 0.3);
    ctx.lineTo(0.3, 0.3);
    ctx.fill();
  });
  const screens = [];
  for (let r = 0; r < rows; r += 1) {
    const label = drawn(columns * w, 0.3, 120, (ctx, a, b) => {
      ctx.fillStyle = "#c9d6e3";
      type(ctx, 0.24, 650);
      ctx.fillText(labels[r], 0.08, 0.23);
    });
    put(g, new THREE.PlaneGeometry(columns * w, 0.3), new THREE.MeshBasicMaterial({ map: label.map, transparent: true, toneMapped: false }), 0, height(r) + 0.53, -0.06);
    for (let c = 0; c < columns; c += 1) {
      const m = new THREE.MeshBasicMaterial({ map: looks.off, toneMapped: false });
      put(g, rbox(w * 0.94, h * 0.98, 0.1, 0.05), M.steel, (c - (columns - 1) / 2) * w, height(r), -0.1);
      put(g, new THREE.PlaneGeometry(0.78, 0.55), m, (c - (columns - 1) / 2) * w, height(r), -0.03);
      screens.push({ show(name) { m.map = looks[name]; } });
    }
  }
  // The beacon: a small lighthouse that sweeps the tapes.
  const { tower, turn, ray, core } = lighthouse(scene, AT.wall, 0.9, 1);
  turn.rotation.x = 0.32;
  return { group: g, screens, tower, turn, ray, core };
}

// --- the five checks --------------------------------------------------------------

function buildChecks(scene, names) {
  const g = group(scene, AT.checks, 0, -0.5);
  const frame = std(0x3a4a5e, { roughness: 0.4, metalness: 0.4 });
  const gap = 1.95, middle = (names.length - 1) / 2;
  const gates = names.map((name, i) => {
    const x = (i - middle) * gap;
    const gate = group(g, x, 0, 0);
    gate.rotation.y = 0.75;
    [-0.82, 0.82].forEach((z) => {
      put(gate, rbox(0.15, 2.3, 0.17, 0.04), frame, 0, 1.15, z);
      put(gate, new THREE.CylinderGeometry(0.2, 0.24, 0.06, 24), M.ink, 0, 0.03, z);
    });
    put(gate, rbox(0.15, 0.17, 1.81, 0.04), frame, 0, 2.27, 0);
    const strip = lit(COLOR.moon, 0.3);
    [-0.72, 0.72].forEach((z) => put(gate, rbox(0.05, 2.05, 0.03, 0.012), strip, 0.06, 1.12, z));
    // The bar that comes down when the answer is no.
    const arm = group(gate, 0, 1.1, -0.72);
    const bar = lit(COLOR.blue, 1.2);
    put(arm, rbox(0.07, 0.1, 1.42, 0.03), bar, 0, 0, 0.71);
    const flash = glowSprite(COLOR.blue, 2.6, 0);
    flash.position.set(0, 1.1, 0.1);
    gate.add(flash);
    const sign = drawn(1.6, 0.46, 240, (ctx, w, h, state = "off") => {
      ctx.fillStyle = { off: "#24344a", yes: "#eaf3ff", no: "#2f86ff" }[state];
      ctx.beginPath();
      ctx.roundRect(0, 0, w, h, 0.1);
      ctx.fill();
      ctx.fillStyle = ctx.strokeStyle = { off: "#ffffff", yes: "#15202b", no: "#ffffff" }[state];
      type(ctx, 0.27, 750);
      ctx.fillText(name, 0.46, 0.325);
      ctx.lineWidth = 0.045;
      ctx.lineCap = ctx.lineJoin = "round";
      ctx.beginPath();
      if (state === "yes") { ctx.moveTo(0.14, 0.24); ctx.lineTo(0.21, 0.31); ctx.lineTo(0.33, 0.15); ctx.stroke(); }
      else if (state === "no") { ctx.moveTo(0.16, 0.15); ctx.lineTo(0.32, 0.31); ctx.moveTo(0.32, 0.15); ctx.lineTo(0.16, 0.31); ctx.stroke(); }
      else ctx.fillText(String(i + 1), 0.17, 0.325);
    });
    put(g, new THREE.PlaneGeometry(1.6, 0.46), new THREE.MeshBasicMaterial({ map: sign.map, transparent: true, toneMapped: false }), x, 2.72, 0.35);
    return {
      x: AT.checks + x,
      sign: sign.redraw,
      bar(k) { arm.rotation.x = -Math.PI / 2 * (1 - k); arm.visible = k > 0.01; },
      light(color, k) { strip.color.set(color).multiplyScalar(0.3 + k); flash.material.color.set(color); flash.material.opacity = 0.6 * k; },
    };
  });
  const bot = makeBot();
  bot.group.position.set(-middle * gap - 1.95, 0, -0.2);
  bot.group.rotation.y = 0.9;
  g.add(bot.group);
  const guard = makeBot({ guard: true });
  guard.group.position.set(gap / 2, 0, -1.9);
  guard.group.scale.setScalar(1.3);
  g.add(guard.group);
  const tray = group(g, middle * gap + 1.8, 0, 0.1);
  put(tray, rbox(1.35, 0.46, 0.85, 0.06), M.steel, 0, 0.23, 0);
  const ahead = drawn(1.25, 0.3, 300, (ctx, w) => {
    ctx.fillStyle = "#f1f4f8";
    ctx.textAlign = "center";
    type(ctx, 0.2, 750);
    ctx.fillText("Goes ahead", w / 2, 0.22);
  });
  put(tray, new THREE.PlaneGeometry(1.25, 0.3), new THREE.MeshBasicMaterial({ map: ahead.map, transparent: true, toneMapped: false }), 0, 0.23, 0.43);
  // What the AI is asking for this time.
  const card = group(scene);
  const paper = drawn(1.3, 0.6, 300, (ctx, w, h, text = "") => {
    ctx.fillStyle = "#fffaf0";
    ctx.fillRect(0, 0, w, h);
    ctx.fillStyle = "#53606d";
    type(ctx, 0.085, 550);
    ctx.fillText("The AI asks to", 0.08, 0.14);
    ctx.fillStyle = "#15202b";
    type(ctx, 0.145, 750);
    text.split("\n").forEach((line, i) => ctx.fillText(line, 0.08, 0.33 + i * 0.165));
  });
  const sheet = put(card, new THREE.PlaneGeometry(1.3, 0.6), new THREE.MeshStandardMaterial({
    map: paper.map, side: THREE.DoubleSide, roughness: 0.9, emissive: 0xffffff, emissiveMap: paper.map, emissiveIntensity: 0.35 }));
  sheet.castShadow = true;
  return { group: g, gates, bot, guard, card, ask: paper.redraw, start: v(AT.checks - middle * gap - 1.5, 1.45, 0.75), end: v(AT.checks + middle * gap + 1.8, 0.83, -0.35) };
}

// --- the record -------------------------------------------------------------------

// Every line shows its own fingerprint at the bottom, and the one before it at the top.
function fingerprint(ctx, seed, x, y, w, color) {
  const next = random(seed * 7919 + 13);
  next();
  ctx.fillStyle = color;
  for (let i = 0; i < 12; i += 1) if (next() > 0.42) ctx.fillRect(x + (i / 12) * w, y, (w / 12) * (0.35 + next() * 0.65), 0.13);
}
function buildRecord(scene, verdicts) {
  const g = group(scene, AT.record, 0, -0.7);
  const gap = 1.3, middle = (verdicts.length - 1) / 2;
  put(g, rbox(verdicts.length * gap + 1, 0.14, 0.62, 0.05), M.steel, 0.15, 0.66, 0);
  [-1, 1].forEach((side) => put(g, rbox(0.34, 0.62, 0.5, 0.05), M.dark, side * middle * gap, 0.31, 0));
  const lines = verdicts.map((verdict, i) => {
    const x = (i - middle) * gap;
    const plate = group(g, x, 1.52, 0);
    plate.userData.line = i;
    put(plate, rbox(1.08, 1.5, 0.1, 0.09), M.ink);
    const face = drawn(0.98, 1.38, 260, (ctx, w, h, state = "plain", changed = false) => {
      ctx.fillStyle = { plain: "#e9eef4", good: "#ffffff", bad: "#ff9a63" }[state];
      ctx.beginPath();
      ctx.roundRect(0, 0, w, h, 0.05);
      ctx.fill();
      fingerprint(ctx, i, 0.09, 0.09, w - 0.18, "#8d9cac");
      const now = changed ? (verdict === "Stopped" ? "Allowed" : "Stopped") : verdict;
      ctx.fillStyle = "#53606d";
      type(ctx, 0.1, 600);
      ctx.fillText(`Line ${i + 1}`, 0.09, 0.42);
      if (state !== "plain") {
        ctx.strokeStyle = state === "good" ? "#1f6fd6" : "#a03500";
        ctx.lineWidth = 0.035;
        ctx.lineCap = ctx.lineJoin = "round";
        ctx.beginPath();
        if (state === "good") { ctx.moveTo(w - 0.24, 0.38); ctx.lineTo(w - 0.18, 0.44); ctx.lineTo(w - 0.08, 0.32); }
        else { ctx.moveTo(w - 0.21, 0.33); ctx.lineTo(w - 0.1, 0.44); ctx.moveTo(w - 0.1, 0.33); ctx.lineTo(w - 0.21, 0.44); }
        ctx.stroke();
      }
      ctx.fillStyle = changed ? "#a03500" : "#15202b";
      type(ctx, 0.2, 800);
      ctx.fillText(now, 0.09, 0.66);
      ctx.fillStyle = "#b8c3cf";
      [0.76, 0.86, 0.96].forEach((y, n) => ctx.fillRect(0.09, y, (w - 0.18) * (0.95 - n * 0.2 - (i % 3) * 0.08), 0.04));
      fingerprint(ctx, changed ? i + 101 : i + 1, 0.09, 1.16, w - 0.18, changed ? "#a03500" : "#15202b");
    });
    put(plate, new THREE.PlaneGeometry(0.98, 1.38), new THREE.MeshBasicMaterial({ map: face.map, transparent: true, color: 0xdde4ec }), 0, 0, 0.056);
    const spill = glowSprite(COLOR.orange, 2.4, 0);
    spill.position.set(0, 0, -0.3);
    plate.add(spill);
    const link = group(g, x + gap / 2, 1.52, 0);
    [-0.05, 0.05].forEach((at, n) => put(link, new THREE.TorusGeometry(0.075, 0.022, 10, 24), M.chrome, at, 0, 0.03, [n ? Math.PI / 2 : 0, 0, 0]));
    link.visible = i < verdicts.length - 1;
    return { plate, link, show: face.redraw, glow(color, k) { spill.material.color.set(color); spill.material.opacity = k; } };
  });
  const scan = glowSprite(COLOR.moon, 1.7, 0);
  g.add(scan);
  const guard = makeBot({ guard: true });
  guard.group.position.set(middle * gap + 1.0, 0, 1.25);
  guard.group.rotation.y = -0.45;
  g.add(guard.group);
  return { group: g, lines, scan, guard, x: (i) => (i - middle) * gap };
}

// --- a whole company ------------------------------------------------------------------

function lighthouse(parent, x, z, size) {
  const tower = group(parent, x, 0, z);
  tower.scale.setScalar(size);
  put(tower, new THREE.CylinderGeometry(0.2, 0.34, 0.75, 32), M.shell, 0, 0.38, 0);
  put(tower, new THREE.CylinderGeometry(0.25, 0.3, 0.14, 32), M.blue, 0, 0.44, 0);
  put(tower, new THREE.CylinderGeometry(0.28, 0.28, 0.05, 32), M.ink, 0, 0.78, 0);
  const core = put(tower, new THREE.CylinderGeometry(0.14, 0.14, 0.24, 24), lit(COLOR.amber, 1.3), 0, 0.92, 0);
  put(tower, new THREE.ConeGeometry(0.24, 0.2, 32), M.blue, 0, 1.14, 0);
  const turn = group(tower, 0, 0.92, 0);
  const ray = beam(COLOR.amber, 0.95, 4.2, 0.2);
  ray.rotation.x = Math.PI / 2;
  ray.position.z = -2.1;
  turn.add(ray);
  const spill = glowSprite(COLOR.amber, 1.6 * size, 0.8);
  spill.position.y = 0.92;
  spill.scale.setScalar(1.6);
  tower.add(spill);
  return { tower, turn, ray, core, spill };
}
// Many robots at once, drawn as instances of the same few shapes.
function crowd(parent, spots, guard) {
  const low = { bevel: 2, curve: 3 };
  const shell = guard ? M.blue : M.shell;
  const parts = [
    [new THREE.CylinderGeometry(0.3, 0.38, 0.16, 14), M.ink, [0, 0.1, 0]],
    [rbox(0.74, 0.82, 0.54, 0.24, low), shell, [0, 0.62, 0]],
    [rbox(1.0, 0.72, 0.66, 0.26, low), shell, [0, 1.44, 0]],
    [rbox(0.82, 0.52, 0.08, 0.17, low), M.ink, [0, 1.43, 0.31]],
    ...(guard ? [[new THREE.SphereGeometry(0.6, 18, 8, 0, Math.PI * 2, 0, Math.PI / 2).scale(1, 0.7, 0.84), M.navy, [0, 1.63, 0]]] : []),
  ];
  const eyes = new THREE.MeshBasicMaterial({ toneMapped: false });
  [-0.17, 0.17].forEach((x) => parts.push([new THREE.BoxGeometry(0.09, 0.19, 0.03), eyes, [x, 1.44, 0.365]]));
  const at = new THREE.Object3D(), tint = new THREE.Color(COLOR.moon);
  const meshes = parts.map(([shape, material, offset]) => {
    const mesh = new THREE.InstancedMesh(shape.clone().translate(...offset), material, spots.length);
    mesh.frustumCulled = false;
    if (material === eyes) spots.forEach((_, i) => mesh.setColorAt(i, tint));
    parent.add(mesh);
    return mesh;
  });
  return {
    size(i, k) {
      at.position.copy(spots[i]);
      at.scale.setScalar(Math.max(k, 0.0001));
      at.rotation.y = guard ? -0.25 : 0;
      at.updateMatrix();
      meshes.forEach((mesh) => { mesh.setMatrixAt(i, at.matrix); mesh.instanceMatrix.needsUpdate = true; });
    },
    eyes(i, color) { meshes.slice(-2).forEach((mesh) => { mesh.setColorAt(i, tint.set(color)); mesh.instanceColor.needsUpdate = true; }); },
  };
}
function buildHall(scene, systems, small) {
  const g = group(scene, AT.hall, 0, 0);
  const cols = small ? 9 : 13, rows = small ? 5 : 6;
  const spots = [];
  for (let r = 0; r < rows; r += 1) {
    for (let c = 0; c < cols; c += 1) spots.push(v((c - (cols - 1) / 2) * 2.5 + (r % 2 ? 0.6 : -0.6), 0, 1.6 - r * 3.1));
  }
  const tricked = Math.floor(cols / 2); // in the first row, in the middle
  const beside = v(0.82, 0, 0.35);
  const bots = crowd(g, spots, false), guards = crowd(g, spots.map((p) => p.clone().add(beside)), true);
  spots.forEach((_, i) => bots.size(i, 1));
  const rings = new THREE.InstancedMesh(new THREE.RingGeometry(0.98, 1.05, 40).rotateX(-Math.PI / 2), new THREE.MeshBasicMaterial({ transparent: true, blending: THREE.AdditiveBlending, depthWrite: false, toneMapped: false }), spots.length);
  rings.frustumCulled = false;
  const at = new THREE.Object3D(), tint = new THREE.Color();
  spots.forEach((p, i) => {
    at.position.set(p.x + 0.4, 0.02, p.z + 0.15);
    at.updateMatrix();
    rings.setMatrixAt(i, at.matrix);
    rings.setColorAt(i, tint.set(0));
  });
  g.add(rings);
  const back = 1.6 - rows * 3.1 - 2.5;
  const beacon = lighthouse(g, 0, back + 1.2, 3.4);

  // What the assistants can reach.
  const wide = (cols - 1) * 2.5;
  const doors = systems.map((name, i) => {
    const door = group(g, (i / (systems.length - 1) - 0.5) * wide * 0.94, 0, back - 1.5);
    put(door, rbox(3.7, 5, 0.7, 0.12), std(0x1c2734, { roughness: 0.7 }), 0, 2.5, 0);
    const edge = lit(COLOR.moon, 0.3);
    put(door, rbox(3.2, 0.07, 0.05, 0.02), edge, 0, 2.95, 0.38);
    const sign = drawn(3.3, 0.8, 160, (ctx, w) => {
      ctx.fillStyle = "#f1f4f8";
      ctx.textAlign = "center";
      type(ctx, 0.62, 750);
      ctx.fillText(name, w / 2, 0.6);
    });
    put(door, new THREE.PlaneGeometry(3.3, 0.8), new THREE.MeshBasicMaterial({ map: sign.map, transparent: true, toneMapped: false, fog: false }), 0, 3.55, 0.38);
    const spill = glowSprite(COLOR.orange, 8, 0);
    spill.position.set(0, 2.6, 0.8);
    door.add(spill);
    return { spot: door.position.clone().add(v(0, 2.2, 0.5)), light(color, k) { edge.color.set(color).multiplyScalar(0.3 + k); spill.material.color.set(color); spill.material.opacity = 0.55 * k; } };
  });
  // Where the trick spreads when nothing stands in its way.
  const from = spots[tricked].clone().add(v(0, 1.5, 0));
  const streaks = doors.map((door) => {
    const path = new THREE.QuadraticBezierCurve3(from, from.clone().lerp(door.spot, 0.5).add(v(0, 4.5, 0)), door.spot);
    const mesh = new THREE.Mesh(new THREE.TubeGeometry(path, 60, 0.05, 6), lit(COLOR.orange, 1.6));
    mesh.geometry.setDrawRange(0, 0);
    g.add(mesh);
    return mesh;
  });
  // Every guard writes to the same record.
  const top = v(0, 3.2, back + 1.2);
  const near = spots.map((p, i) => [p.distanceTo(spots[tricked]), i]).sort((a, b) => a[0] - b[0]).map(([, i]) => i);
  const line = new THREE.BufferGeometry().setFromPoints(near.flatMap((i) => [spots[i].clone().add(beside).setY(1.9), top]));
  const threads = new THREE.LineSegments(line, new THREE.LineBasicMaterial({ color: COLOR.blue, transparent: true, opacity: 0.34, blending: THREE.AdditiveBlending, depthWrite: false }));
  threads.frustumCulled = false;
  g.add(threads);
  const hit = glowSprite(COLOR.blue, 4.2, 0);
  hit.position.copy(spots[tricked]).add(v(0.6, 1.2, 0.5));
  g.add(hit);
  const far = spots[near.at(-1)].distanceTo(spots[tricked]);
  return {
    group: g, doors, beacon, hit, spots, tricked, bots,
    trick(on) { bots.eyes(tricked, on ? COLOR.orange : COLOR.moon); rings.setColorAt(tricked, tint.set(on ? COLOR.orange : 0)); rings.instanceColor.needsUpdate = true; },
    // The guards arrive in a wave that starts at the tricked assistant.
    guard(k, ease = (t) => t) {
      spots.forEach((p, i) => {
        const t = Math.min(Math.max(k * 1.7 - (p.distanceTo(spots[tricked]) / far) * 0.7, 0), 1);
        guards.size(i, ease(t));
        rings.setColorAt(i, tint.set(COLOR.blue).multiplyScalar(t * 0.8));
      });
      rings.instanceColor.needsUpdate = true;
    },
    threads(k) { line.setDrawRange(0, Math.round(k * spots.length) * 2); },
    spread(k) { streaks.forEach((mesh) => mesh.geometry.setDrawRange(0, Math.floor(60 * k) * 36)); },
  };
}

// --- the plans --------------------------------------------------------------------------

const ICONS = {
  ask(c) { c.arc(0, -0.16, 0.13, 0, 7); c.moveTo(-0.26, 0.26); c.quadraticCurveTo(-0.24, 0.02, 0, 0.02); c.quadraticCurveTo(0.24, 0.02, 0.26, 0.26); c.moveTo(0.36, -0.02); c.lineTo(0.44, 0.07); c.lineTo(0.6, -0.14); },
  alarm(c) { c.moveTo(-0.24, 0.16); c.quadraticCurveTo(-0.17, 0.08, -0.17, -0.06); c.arc(0, -0.08, 0.17, Math.PI, 0); c.quadraticCurveTo(0.17, 0.08, 0.24, 0.16); c.closePath(); c.moveTo(-0.06, 0.25); c.lineTo(0.06, 0.25); c.moveTo(-0.38, -0.2); c.quadraticCurveTo(-0.46, -0.05, -0.38, 0.1); c.moveTo(0.38, -0.2); c.quadraticCurveTo(0.46, -0.05, 0.38, 0.1); },
  gaps(c) { c.roundRect(-0.2, -0.04, 0.4, 0.31, 0.04); c.moveTo(-0.12, -0.04); c.lineTo(-0.12, -0.14); c.arc(0, -0.14, 0.12, Math.PI, 0); c.lineTo(0.12, -0.04); c.moveTo(0, 0.07); c.lineTo(0, 0.16); },
  copy(c) { c.roundRect(-0.36, -0.24, 0.32, 0.44, 0.03); c.moveTo(-0.28, -0.12); c.lineTo(-0.12, -0.12); c.moveTo(-0.28, -0.02); c.lineTo(-0.12, -0.02); c.moveTo(0.02, -0.02); c.lineTo(0.14, -0.02); c.roundRect(0.18, -0.24, 0.32, 0.44, 0.03); c.moveTo(0.26, -0.12); c.lineTo(0.42, -0.12); c.moveTo(0.26, -0.02); c.lineTo(0.42, -0.02); },
  real(c) { c.rect(-0.3, -0.26, 0.32, 0.54); c.rect(0.02, -0.06, 0.26, 0.34); [-0.16, 0, 0.14].forEach((y) => { c.moveTo(-0.22, y); c.lineTo(-0.16, y); c.moveTo(-0.11, y); c.lineTo(-0.05, y); }); c.moveTo(0.11, 0.06); c.lineTo(0.19, 0.06); },
  test(c) { [[-0.32, 0.06], [0.32, 0.06], [0, -0.1]].forEach(([x, y]) => { c.roundRect(x - 0.15, y - 0.11, 0.3, 0.24, 0.07); c.moveTo(x - 0.05, y - 0.02); c.lineTo(x - 0.05, y + 0.04); c.moveTo(x + 0.05, y - 0.02); c.lineTo(x + 0.05, y + 0.04); }); },
};
function buildPlans(scene, plans) {
  const g = group(scene, AT.plans, 0, -1.2);
  const w = 2.7, h = 1.6;
  const sheets = plans.map(([name, title], i) => {
    const home = v((i % 3 - 1) * (w + 0.22), 3.6 - Math.floor(i / 3) * (h + 0.22), 0);
    const art = drawn(w, h, 220, (ctx) => {
      ctx.fillStyle = "#123a7a";
      ctx.beginPath();
      ctx.roundRect(0, 0, w, h, 0.06);
      ctx.fill();
      ctx.strokeStyle = "rgba(150,195,255,0.2)";
      ctx.lineWidth = 0.008;
      ctx.beginPath();
      for (let x = 0.15; x < w; x += 0.15) { ctx.moveTo(x, 0); ctx.lineTo(x, h); }
      for (let y = 0.15; y < h; y += 0.15) { ctx.moveTo(0, y); ctx.lineTo(w, y); }
      ctx.stroke();
      ctx.strokeStyle = "#e4efff";
      ctx.lineWidth = 0.035;
      ctx.lineCap = ctx.lineJoin = "round";
      ctx.save();
      ctx.translate(w / 2 - (name === "ask" ? 0.14 : name === "copy" ? 0.07 : 0), 0.62);
      ctx.scale(1.35, 1.35);
      ctx.beginPath();
      ICONS[name](ctx);
      ctx.stroke();
      ctx.restore();
      ctx.fillStyle = "#ffffff";
      ctx.textAlign = "center";
      type(ctx, 0.24, 750);
      ctx.fillText(title, w / 2, 1.38);
    });
    const sheet = group(g, home.x, home.y, home.z);
    const face = new THREE.MeshBasicMaterial({ map: art.map, transparent: true, side: THREE.DoubleSide, toneMapped: false });
    put(sheet, new THREE.PlaneGeometry(w, h), face);
    const spill = glowSprite(COLOR.blue, 5, 0);
    spill.position.z = -0.2;
    sheet.add(spill);
    return { sheet, home, glow(k) { face.color.setScalar(0.3 + 0.8 * k); spill.material.opacity = 0.4 * k; } };
  });
  const bot = makeBot(), guard = makeBot({ guard: true });
  bot.group.position.set(-1.5, 0, 1.3);
  guard.group.position.set(1.4, 0, 1.3);
  [bot, guard].forEach((one) => one.group.scale.setScalar(0.72));
  bot.group.rotation.y = Math.PI - 0.5;
  guard.group.rotation.y = Math.PI + 0.5;
  g.add(bot.group, guard.group);
  return { group: g, sheets, bot, guard };
}

export function buildSet(scene, { tries, checks, known, tapes, questions, record, systems, plans, small }) {
  const lamps = [];
  buildRoom(scene, lamps);
  const title = group(scene, AT.title, 2.0, 1.2);
  const hero = makeLetter(1100);
  hero.scale.setScalar(2.5);
  title.add(hero);
  return {
    lamps, title: { group: title, letter: hero },
    ...buildDesk(scene),
    bob: buildMailbox(scene, "Bob", AT.gate + 2.5, -1.0, 0xdfe7ee),
    stranger: buildMailbox(scene, "A stranger", AT.gate + 4.3, 0.3, 0x2c3440),
    gate: buildGate(scene),
    bike: buildBike(scene),
    checks: buildChecks(scene, questions),
    vault: buildVault(scene, tries),
    shield: buildShield(scene, checks, known),
    record: buildRecord(scene, record),
    wall: buildWall(scene, tapes.labels, tapes.columns),
    hall: buildHall(scene, systems, small),
    plans: buildPlans(scene, plans),
  };
}
// What shiny things reflect: a dark studio with a few soft lights.
export function studio(renderer) {
  const room = new THREE.Scene();
  room.background = new THREE.Color(0x05080e);
  const card = (color, k, w, h, x, y, z) => {
    const m = new THREE.Mesh(new THREE.PlaneGeometry(w, h), new THREE.MeshBasicMaterial({ color: new THREE.Color(color).multiplyScalar(k), side: THREE.DoubleSide }));
    m.position.set(x, y, z);
    m.lookAt(0, 0, 0);
    room.add(m);
  };
  card(0xffe2bd, 7, 6, 3, -5, 6, 4);
  card(0x86b4ff, 5, 3, 7, 8, 2, 1);
  card(0x3a62a8, 3, 9, 2, 0, 1, -9);
  const maker = new THREE.PMREMGenerator(renderer);
  const { texture } = maker.fromScene(room, 0.03);
  maker.dispose();
  return texture;
}
export { THREE };
