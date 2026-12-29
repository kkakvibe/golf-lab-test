"use strict";
// SC4 PRO 수신 해석: 프레임 검사 → 6조각 조립 → 공통 스키마 v0.2 이벤트.
// 규격: research/sc4-protocol/BLE_PROTOCOL.md, 계획 v1.6.2 docs/04 §2. 장비로 보내는 코드는 없다.
const Sc4 = (() => {
  const ALGORITHM = "sc4-core/0.2.3";
  const EDGE = [Math.fround(11.099), Math.fround(11.101)]; // 방향 경계 11.1° ±0.001°, 장비 값과 같은 float32 정밀도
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
   * 연결 하나의 조각 조립. 연결마다 새로 만든다.
   * 같은 index가 다시 쓰일 수 있어 index마다 세대(조립) 이력을 남긴다. seq 2~6에는 시각이 없으므로
   * 어느 세대의 조각인지 가를 수 없으면 추측하지 않고 held로 발행을 막는다.
   * 같은 index의 앞 세대가 온전히 완성되지 않았으면 그 빠진 조각이 뒤늦게 섞일 수 있어 새 세대도 held다.
   * 앞 연결들에도 같은 기준을 쓴다.
   *
   * feed 결과 type
   *   opened/added 진행 중, complete 발행 가능, held 6조각이 모였지만 세대가 모호함
   *   duplicate 조립 중 같은 조각이 다시 옴(명백한 재전송)
   *   repeat 끝난 샷과 같은 조각이 다시 옴. 별개의 샷일 가능성이 남아 재전송으로 단정하지 않고 보존
   *   late 닫힌 미완성 샷에 없던 조각, conflict 같은 자리에 다른 내용
   * closed: 새 샷 때문에 닫힌 조립. retract: 이미 발행했다면 집계에서 빼야 하는 조립
   */
  class Assembler {
    /** past: 앞 연결들의 조립 목록(all). 그 조각이 재접속 뒤에 올 수 있다. 얼마나 거슬러 볼지는 부르는 쪽이 정한다 */
    constructor(past = []) { this.gens = new Map(); this.open = null; this.past = past; }
    get all() { return [...this.gens.values()].flat(); }
    /** 남은 미완성 조립을 닫는다(새 샷, 끊김, 시험 종료). */
    close() {
      const a = this.open;
      this.open = null;
      if (a?.status === "open") a.status = "incomplete";
      return a;
    }
    #start({ index, ...data }) {
      const closed = this.close(), gens = this.gens.get(index) ?? [];
      const ambiguous = data.seq !== 1 || gens.some(g => g.status !== "complete");
      const a = { index, parts: {}, conflicts: [], repeats: [], ambiguous, status: "open" };
      // 새 seq 1보다 먼저 와서 앞 세대의 충돌로 보관된 조각은 이 세대의 것일 수 있다
      for (const c of gens.at(-1)?.conflicts ?? []) {
        if (c.offered) continue;
        c.offered = true;
        if (a.parts[c.seq]) { a.conflicts.push({ ...c }); a.status = "conflict"; } else a.parts[c.seq] = c;
      }
      this.gens.set(index, [...gens, a]);
      this.open = a;
      return closed;
    }
    /** 앞 연결들의 같은 index 샷 때문에 조각의 출처를 확신할 수 없는지. */
    #doubtful(a) {
      const speed = g => g.parts[1]?.data.mode === 255;
      return this.past.some(g => {
        if (g.index !== a.index) return false;
        const same = s => g.parts[s]?.raw === a.parts[s].raw, seqs = Object.keys(a.parts);
        if (g.parts[1] && time(g.parts[1].data) === time(a.parts[1].data)) // 같은 샷의 재수신. 앞에서 완성됐다면 비교는 compare가 맡는다
          return g.status !== "complete" && seqs.some(s => g.parts[s] && !same(s));
        // 스피드 스윙끼리의 seq 4~6은 지표로 쓰지 않고 대부분 같은 값이라 겹쳐도 결과가 달라지지 않는다
        return g.status !== "complete" || seqs.some(s => same(s) && !(s > 3 && speed(g) && speed(a)));
      });
    }
    feed(data, raw, ref) {
      const { index, seq } = data, gens = this.gens.get(index) ?? [], last = gens.at(-1), part = { seq, raw, ref, data };
      const has = g => g.parts[seq]?.raw === raw;
      const again = g => { if (g === this.open) return { type: "duplicate", assembly: g }; g.repeats.push(part); return { type: "repeat", assembly: g }; };
      const clash = g => {
        const retract = g.status === "complete" ? g : null;
        g.conflicts.push(part); g.status = "conflict";
        return { type: "conflict", assembly: g, retract };
      };
      let closed = null, type = "added";
      if (seq === 1) {
        const known = gens.findLast(g => g.parts[1] && time(g.parts[1].data) === time(data));
        if (known) return has(known) ? again(known) : clash(known);
        if (!last || last !== this.open || last.parts[1]) { closed = this.#start(data); type = "opened"; }
      } else if (!last) { closed = this.#start(data); type = "opened"; }
      else {
        const older = gens.slice(0, -1).findLast(has);
        if (has(last)) return again(last);
        if (last !== this.open) {
          if (older) return again(older);
          if (last.parts[seq]) return clash(last);
          last.conflicts.push(part);
          return { type: "late", assembly: last };
        }
        if (last.parts[seq]) return older ? again(older) : clash(last);
        if (older) last.ambiguous = true; // 앞 세대의 재전송인지, 우연히 같은 새 조각인지 알 수 없다
      }
      const a = this.open;
      a.parts[seq] = part;
      if (mask(a) !== 63) return { type, assembly: a, closed };
      this.open = null;
      if (a.status === "open") a.status = a.ambiguous || this.#doubtful(a) ? "held" : "complete";
      return { type: a.status, assembly: a, closed };
    }
  }
  /** 재접속 등으로 다시 받은 샷인지. earlier: 장비 시각·index·모드가 같은 기존 샷의 원본 6개 목록들 */
  const compare = (raws, earlier) => !earlier.length ? "new" : earlier.some(e => e.join() === raws.join()) ? "repeat" : "conflict";
  const time = x => DATE.map(k => x[k]).join();
  const mask = a => Object.keys(a.parts).reduce((m, s) => m | 1 << (s - 1), 0);
  const refs = a => Object.keys(a.parts).map(s => a.parts[s].ref);
  const raws = a => Object.keys(a.parts).map(s => a.parts[s].raw);
  const merge = a => { const { seq, ...r } = Object.assign({}, ...Object.values(a.parts).map(p => p.data)); return r; };

  const DATE = ["year", "month", "day", "hour", "minute", "second"];
  function deviceTime(r) {
    const d = new Date(Date.UTC(2000 + r.year, r.month - 1, r.day, r.hour, r.minute, r.second));
    if (Number.isNaN(d.getTime())) return null;
    const s = d.toISOString().slice(0, 19);
    const p = n => String(n).padStart(2, "0");
    return s === `${2000 + r.year}-${p(r.month)}-${p(r.day)}T${p(r.hour)}:${p(r.minute)}:${p(r.second)}` ? s : null;
  }
  // 잠정 검사 범위. 벗어나도 값은 남기고 의심으로 표시한다. 장비의 측정 한계나 정확도가 아니다
  const RANGE = { "m/s": [0, 150], m: [0, 600], rpm: [0, 20000], deg: [-90, 90], hPa: [300, 1100], C: [-40, 85] };
  function metrics(r) {
    const m = {};
    const set = (key, unit, value, validity = "valid", reason_codes = [], extra) => { m[key] = { value, unit, provenance: "device_reported", validity, reason_codes, ...extra }; };
    const dev = (key, unit, x, signed) => {
      if (!Number.isFinite(x)) return set(key, unit, null, "invalid", ["non_finite_value"], { raw_value: String(x) });
      const [lo, hi] = RANGE[unit], impossible = unit === "deg" ? Math.abs(x) > 180 : ["m/s", "m", "rpm"].includes(unit) && !signed && x < 0;
      if (impossible) return set(key, unit, null, "invalid", ["out_of_range"], { raw_value: x });
      if (x < (signed ? -hi : lo) || x > hi) return set(key, unit, x, "suspect", ["outside_provisional_range"], { raw_value: x });
      set(key, unit, x);
    };
    const suspect = (key, ...why) => { const x = m[key]; if (x.value !== null) { x.validity = "suspect"; x.reason_codes.push(...why); } };
    const none = (key, unit, why, extra) => { m[key] = { value: null, unit, provenance: "unknown", validity: "missing", reason_codes: [why], ...extra }; };
    const speed = (key, x) => x === 0 ? set(key, "m/s", null, "invalid", ["zero_speed_reported"], { raw_value: 0 }) : dev(key, "m/s", x);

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
    for (const k of ["spin_rpm", "backspin_rpm"]) if (m[k].value === 0) { suspect(k, "zero_spin_unverified"); m[k].raw_value = 0; }

    // 관찰된 +100 표시. 100을 뺀 값이 0~90°일 때만 후보로 해석한다(제조사 규격 아님)
    const flagged = r.launch_angle >= 100 && r.launch_angle <= 190;
    dev("launch_angle_deg", "deg", flagged ? r.launch_angle - 100 : r.launch_angle);
    if (flagged) { suspect("launch_angle_deg", "launch_angle_flagged"); m.launch_angle_deg.raw_value = r.launch_angle; }
    if (flagged || m.launch_angle_deg.value === null) for (const k of ["carry_m", "total_m", "apex_m"]) suspect(k, "input_suspect");

    dev("launch_direction_deg", "deg", r.launch_direction);
    const side = Math.abs(r.launch_direction);
    if (side > EDGE[1]) suspect("launch_direction_deg", "direction_outside_observed_range");
    else if (side >= EDGE[0]) suspect("launch_direction_deg", "launch_direction_at_limit");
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
    if (mask(a) !== 63) return { event: null, quarantine: ["packet_incomplete"] };
    if (a.status !== "complete") return { event: null, quarantine: ["packet_conflict"] };
    const r = merge(a), device_time = deviceTime(r), quarantine = [];
    if (r.unit !== 4) quarantine.push("unit_unverified");
    if (r.mode !== 0 && r.mode !== 255) quarantine.push("mode_unverified");
    if (!device_time) quarantine.push(DATE.every(k => Number.isInteger(r[k])) ? "device_time_invalid" : "device_time_missing");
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
  return { ALGORITHM, bytes, hex, check, decodeShot, decodeHistory, Assembler, compare, mask, refs, raws, merge, deviceTime, metrics, toEvent };
})();
if (typeof module !== "undefined") module.exports = Sc4;
