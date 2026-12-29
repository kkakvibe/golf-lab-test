"use strict";
// SC4 PRO 수신 해석: 프레임 검사 → 6조각 조립 → 공통 스키마 v0.2 이벤트.
// 규격: research/sc4-protocol/BLE_PROTOCOL.md, 계획 v1.6 docs/04 §2. 장비로 보내는 코드는 없다.
const Sc4 = (() => {
  const ALGORITHM = "sc4-core/0.2.0", LIMIT = 11.1, LIMIT_TOL = 0.02;
  const PART = {
    1: "year:B month:B day:B hour:B minute:B second:B mode:B club:B loft:f unit:B", 2: "pressure:f temperature:f ball_speed:f",
    3: "club_speed:f launch_angle:f carry:f", 4: "total:f apex:f total_spin:f",
    5: "launch_direction:f tilt:f cal_c:h cal_d:h equalizer:B", 6: "back_spin:H side_spin:h spin_axis:h attack_angle:h club_path:h",
  };
  const HISTORY = `${PART[1]} pressure:f temperature:f ball_speed:f club_speed:f launch_angle:f carry:f total:f apex:f total_spin:f launch_direction:f tilt:f cal_c:h cal_d:h ${PART[6]}`;
  const GET = { B: ["getUint8", 1], H: ["getUint16", 2], h: ["getInt16", 2], f: ["getFloat32", 4] };
  const bytes = h => Uint8Array.from(h.match(/../g) ?? [], x => parseInt(x, 16));
  const hex = b => [...b].map(x => x.toString(16).padStart(2, "0")).join("");
  const check = f => f.length >= 5 && f[0] === 0x53 && f[f.length - 2] === 0x45 && (f.reduce((a, b) => a + b, 0) & 255) === 0;
  function read(v, at, spec, o) {
    for (const s of spec.split(" ")) { const [n, t] = s.split(":"); o[n] = v[GET[t][0]](at, true); at += GET[t][1]; }
    return o;
  }
  const view = f => new DataView(f.buffer, f.byteOffset + 2, f.length - 4);
  /** 실시간 조각. 체크섬은 맞지만 길이나 seq가 규격 밖이면 null. */
  function decodeShot(f) {
    if (!check(f) || f[1] !== 0x73 || f.length !== 20 || !PART[f[4]]) return null;
    const v = view(f);
    return read(v, 3, PART[f[4]], { index: v.getUint16(0, true), seq: f[4] });
  }
  function decodeHistory(f) {
    if (!check(f) || f[1] !== 0x72 || f.length !== 77) return null;
    const v = view(f);
    return read(v, 2, HISTORY, { index: v.getUint16(0, true) });
  }

  /**
   * 연결 하나의 조각 조립. 연결이 바뀌면 새로 만든다(세대 혼합 방지).
   * feed 결과 type: opened/added, complete, duplicate, late, conflict.
   * closed: 새 샷이 시작되어 미완성으로 닫힌 조립. held: 충돌로 정상 집계에서 빼야 하는 완성 조립.
   */
  class Assembler {
    constructor() { this.byIndex = new Map(); this.open = null; }
    #new(p) {
      const closed = this.close();
      this.open = { index: p.index, parts: {}, conflicts: [], status: "open" };
      this.byIndex.set(p.index, this.open);
      return closed;
    }
    /** 남은 미완성 조립을 닫는다(새 샷, 끊김, 시험 종료). */
    close() {
      const a = this.open;
      this.open = null;
      if (a && a.status === "open") a.status = "incomplete";
      return a;
    }
    feed(p, raw, ref) {
      let a = this.byIndex.get(p.index), closed = null, type = "added";
      const old = a?.parts[p.seq], time = x => [x.year, x.month, x.day, x.hour, x.minute, x.second].join();
      const restarted = p.seq === 1 && old && time(old.data) !== time(p); // 장비가 index를 다시 쓴 새 샷
      if (!a || restarted) { closed = this.#new(p); a = this.open; type = "opened"; }
      else if (old?.raw === raw) return { type: "duplicate", assembly: a };
      else if (old) {
        // 어느 쪽이 맞는지 알 수 없다. 둘 다 남기고 정상 발행을 막는다
        const held = a.status === "complete" ? a : null;
        a.conflicts.push({ seq: p.seq, raw, ref });
        a.status = "conflict";
        return { type: "conflict", assembly: a, held };
      } else if (a !== this.open) { a.conflicts.push({ seq: p.seq, raw, ref }); return { type: "late", assembly: a }; }
      a.parts[p.seq] = { raw, ref, data: p };
      if (mask(a) !== 63) return { type, assembly: a, closed };
      this.open = null;
      if (a.status !== "open") return { type: "conflict", assembly: a, closed };
      a.status = "complete";
      return { type: "complete", assembly: a, closed };
    }
  }
  const mask = a => Object.keys(a.parts).reduce((m, s) => m | 1 << (s - 1), 0);
  const refs = a => Object.keys(a.parts).map(s => a.parts[s].ref);
  const merge = a => { const { seq, ...r } = Object.assign({}, ...Object.values(a.parts).map(p => p.data)); return r; };

  function deviceTime(r) {
    const d = new Date(Date.UTC(2000 + r.year, r.month - 1, r.day, r.hour, r.minute, r.second)), s = d.toISOString().slice(0, 19);
    const p = n => String(n).padStart(2, "0");
    return s === `${2000 + r.year}-${p(r.month)}-${p(r.day)}T${p(r.hour)}:${p(r.minute)}:${p(r.second)}` ? s : null;
  }
  // 명백히 불가능한 값만 거르는 넓은 범위. 정확도 판정이 아니다
  const RANGE = { "m/s": [0, 150], m: [0, 600], rpm: [0, 20000], deg: [-90, 90], hPa: [300, 1100], C: [-40, 85] };
  function metrics(r) {
    const m = {};
    const set = (key, unit, value, validity = "valid", reason_codes = [], extra) => { m[key] = { value, unit, provenance: "device_reported", validity, reason_codes, ...extra }; };
    const dev = (key, unit, x, signed) => {
      if (!Number.isFinite(x)) return set(key, unit, null, "invalid", ["non_finite_value"], { raw_value: String(x) });
      const [lo, hi] = RANGE[unit];
      if (x < (signed ? -hi : lo) || x > hi) return set(key, unit, null, "invalid", ["out_of_range"], { raw_value: x });
      set(key, unit, x);
    };
    const suspect = (key, ...why) => { const x = m[key]; if (x.value !== null) { x.validity = "suspect"; x.reason_codes.push(...why); } };
    const none = (key, unit, why, extra) => { m[key] = { value: null, unit, provenance: "unknown", validity: "missing", reason_codes: [why], ...extra }; };
    const speed = (key, x) => x === 0 ? set(key, "m/s", null, "invalid", ["out_of_range"], { raw_value: 0 }) : dev(key, "m/s", x);

    speed("club_speed_mps", r.club_speed);
    dev("air_pressure_hpa", "hPa", r.pressure);
    dev("air_temperature_c", "C", r.temperature);
    if (r.mode === 255) {
      for (const [k, u, x] of [["ball_speed_mps", "m/s", r.ball_speed], ["smash_factor", "1"], ["carry_m", "m", r.carry], ["total_m", "m", r.total],
        ["launch_angle_deg", "deg", r.launch_angle], ["launch_direction_deg", "deg", r.launch_direction], ["apex_m", "m", r.apex], ["spin_rpm", "rpm", r.total_spin],
        ["backspin_rpm", "rpm", r.back_spin], ["side_spin_rpm", "rpm", r.side_spin], ["spin_axis_deg", "deg", r.spin_axis], ["side_carry_m", "m"], ["side_total_m", "m"],
        ["attack_angle_deg", "deg", r.attack_angle], ["club_path_deg", "deg", r.club_path]])
        none(k, u, "not_applicable", x ? { raw_value: Number.isFinite(x) ? x : String(x) } : undefined); // 예상 밖 비제로는 원시값으로 남긴다
      return m;
    }
    speed("ball_speed_mps", r.ball_speed);
    dev("carry_m", "m", r.carry); dev("total_m", "m", r.total); dev("apex_m", "m", r.apex);
    dev("spin_rpm", "rpm", r.total_spin); dev("backspin_rpm", "rpm", r.back_spin);
    for (const k of ["spin_rpm", "backspin_rpm"]) if (m[k].value === 0) suspect(k, "input_suspect"); // 스핀 0의 의미 미확인

    if (r.launch_angle >= 100) { // 관찰된 +100 표시. 대체값일 가능성이 있다
      dev("launch_angle_deg", "deg", r.launch_angle - 100);
      m.launch_angle_deg.raw_value = Number.isFinite(r.launch_angle) ? r.launch_angle : String(r.launch_angle);
      suspect("launch_angle_deg", "launch_angle_flagged");
      for (const k of ["carry_m", "total_m", "apex_m"]) suspect(k, "input_suspect");
    } else dev("launch_angle_deg", "deg", r.launch_angle);

    dev("launch_direction_deg", "deg", r.launch_direction);
    const side = Math.abs(r.launch_direction);
    if (side > LIMIT + LIMIT_TOL) suspect("launch_direction_deg", "direction_outside_observed_range");
    else if (side >= LIMIT - LIMIT_TOL) suspect("launch_direction_deg", "launch_direction_at_limit");
    suspect("launch_direction_deg", "sign_convention_unverified");

    const pair = (a, b) => { for (const [key, unit, x] of [a, b]) set(key, unit, null, "missing", ["zero_pair_ambiguous"], { raw_value: x }); };
    if (!r.side_spin && !r.spin_axis) pair(["side_spin_rpm", "rpm", 0], ["spin_axis_deg", "deg", 0]);
    else {
      dev("side_spin_rpm", "rpm", r.side_spin, true); dev("spin_axis_deg", "deg", r.spin_axis / 100);
      suspect("side_spin_rpm", "sign_convention_unverified"); suspect("spin_axis_deg", "sign_convention_unverified");
    }
    if (!r.attack_angle && !r.club_path) pair(["attack_angle_deg", "deg", 0], ["club_path_deg", "deg", 0]);
    else {
      dev("attack_angle_deg", "deg", r.attack_angle / 100); dev("club_path_deg", "deg", r.club_path / 100);
      suspect("attack_angle_deg", "club_metric_unvalidated"); suspect("club_path_deg", "club_metric_unvalidated", "sign_convention_unverified");
    }
    none("side_carry_m", "m", "not_received"); none("side_total_m", "m", "not_received");
    const bs = m.ball_speed_mps, hs = m.club_speed_mps;
    if (bs.validity === "valid" && hs.validity === "valid") m.smash_factor = { value: bs.value / hs.value, unit: "1", provenance: "calculated", validity: "valid", reason_codes: [], algorithm_version: ALGORITHM };
    else none("smash_factor", "1", "not_received");
    return m;
  }

  /** 완성된 조립 → v0.2 이벤트. 단위·모드·날짜를 확인하지 못하면 event 없이 격리 사유만 준다. */
  function toEvent(a, ctx) {
    const r = merge(a), device_time = deviceTime(r), quarantine = [];
    if (mask(a) !== 63) quarantine.push("packet_incomplete");
    if (a.status === "conflict") quarantine.push("packet_conflict");
    if (r.unit !== 4) quarantine.push("unit_unverified");
    if (r.mode !== 0 && r.mode !== 255) quarantine.push("mode_unverified");
    if (!device_time) quarantine.push("out_of_range");
    if (quarantine.length) return { event: null, quarantine };
    const type = r.mode === 255 ? "speed" : "shot";
    return { quarantine, event: {
      schema_version: "0.2", event_id: ctx.uuid(), event_type: type, session_id: ctx.session_id,
      shot_index: type === "shot" ? ctx.next("shot") : null, speed_index: type === "speed" ? ctx.next("speed") : null,
      device_id: ctx.device_id, connection_id: ctx.connection_id, assembly_id: ctx.uuid(), received_at: ctx.received_at,
      device_time, device_time_zone: null, device_index: r.index, device_index_kind: "live_index",
      device_mode: r.mode, device_unit_code: r.unit, device_club_code: r.club, club_id: null,
      received_seq_mask: 63, assembly_status: "complete", record_status: "active", source: ctx.source, synthetic: ctx.source === "mock",
      raw_refs: refs(a), reason_codes: [], metrics: metrics(r),
    } };
  }
  return { ALGORITHM, bytes, hex, check, decodeShot, decodeHistory, Assembler, mask, refs, merge, metrics, toEvent };
})();
if (typeof module !== "undefined") module.exports = Sc4;
