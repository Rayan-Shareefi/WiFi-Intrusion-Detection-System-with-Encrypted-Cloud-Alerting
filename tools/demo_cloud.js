// Stands in for the cloud in the public demo (tools/build_demo.py puts it into the page).
// HOME is what the real dashboard function answered for a made-up home. Here it is moved to
// today, and changes work like in the real one (cloud/lambda-dashboard), but only in this
// tab: nothing is sent or stored anywhere, and a reload brings everything back.
(() => {
  'use strict';
  const HOUR = 3600, DAY = 86400, REPORT = 300;
  const clock = () => Math.floor(Date.now() / 1000), later = clock() - HOME.now, move = ts => ts && ts + later;
  const seen = () => { const first = move(HOME.lastSeen); return first + REPORT * Math.floor((clock() - first) / REPORT); };   // it reports every 5 minutes
  const has = (text, part) => text.toLowerCase().includes(part.toLowerCase());

  // At which hours of the last week it was connected, in the time zone of the visitor. Some days start or end an hour
  // earlier or later. Looking 45 minutes into each hour is right in every time zone, also in those with half hours.
  function week(d) {
    const newest = Math.floor(clock() / HOUR), until = d.here ? clock() : d.last, arrived = d.here && d.joined || Infinity, n = parseInt(d.mac.slice(-2), 16);
    let bits = 0n;
    for (let k = 0; k < 168; k++) {
      const start = (newest - k) * HOUR, at = new Date((start + 2700) * 1000), late = (at.getDate() * 5 + n) % 3 - 1;
      const out = d.away && at.getDay() % 6 && at.getHours() >= d.away[0] + late && at.getHours() < d.away[1] + late;       // at work, but not at the weekend
      const off = d.evening && at.getHours() < d.evening + late;
      if (start + HOUR > d.first && start <= until && (start + HOUR > arrived || !out && !off)) bits |= 1n << BigInt(k);
    }
    return bits;
  }

  // One record per address. same: it is joined to this one; auto: the app did that by itself.
  const records = new Map(HOME.devices.map(d => [d.mac, {...d, auto: !!d.same, first: move(d.first), last: move(d.last), joined: move(d.joined)}]));
  let alerts = HOME.alerts.map(a => ({...a, ts: move(a.ts), first: move(a.first)})), learning = 0;

  const root = mac => { while (records.get(mac)?.same) mac = records.get(mac).same; return mac; };
  const members = mac => [...records.values()].filter(r => root(r.mac) === mac);
  const typed = r => r.chosen ? {kind: r.chosen, title: HOME.kinds[r.chosen], sure: 2, why: 'you said so'} : r;

  function devices() {
    const out = [...records.values()].filter(r => root(r.mac) === r.mac).map(d => {
      const all = members(d.mac).sort((a, b) => b.here - a.here || b.last - a.last), here = all.filter(r => r.here);
      const {kind, title, sure, why} = d.chosen ? typed(d) : [d, ...all].reduce((a, b) => b.sure > a.sure ? b : a);
      const own = [d, ...all].map(r => r.own).find(Boolean) || '', quiet = here.length ? Math.min(...here.map(r => r.quiet)) : 0;
      return {mac: d.mac, name: d.name, shown: d.name || (d.role || has(title, own) ? '' : own) || title, own, role: d.role, kind, chosen: d.chosen, title, sure, why,
        here: here.length > 0, quiet, joined: Math.max(0, ...here.map(r => r.joined)), first: Math.min(...all.map(r => r.first)),
        hours: [Math.floor(clock() / HOUR), all.reduce((bits, r) => bits | week(r), 0n).toString(16)],
        last: here.length ? seen() - quiet : Math.max(...all.map(r => r.last)), maybe: null,
        addresses: all.flatMap(r => r.addresses.map(a => ({...a, auto: r.auto})))};
    });
    const names = out.map(d => d.shown);
    out.forEach((d, i) => { if (!d.name && names.filter(n => n === names[i]).length > 1) d.shown += ' (' + d.mac.slice(-5) + ')'; });
    const fresh = d => clock() - d.joined < 900 ? -d.joined : 0;
    return out.sort((a, b) => fresh(a) - fresh(b) || (a.shown.toLowerCase() < b.shown.toLowerCase() ? -1 : 1));
  }

  const called = r => r.name || (r.own && !has(typed(r).title, r.own) ? r.own : typed(r).title + ' (' + r.mac.slice(-5) + ')');
  function shownAlert({gone, ...a}) {                                        // with the names and types of now
    if (a.event === 'evil_twin' && a.mine) return {...a, level: 'fine', line: 'you said it is yours · ' + a.line.split(' · ').pop()};
    if (a.event !== 'unknown_device') return a;
    const r = records.get(a.mac);
    if (!r) return {...a, ...gone, device: undefined};
    const d = records.get(root(a.mac)), {title, why} = typed(r), who = called(d);
    return {...a, device: d.mac, line: who + (who.includes(title) ? '' : ' · ' + title),
      what: a.what.map(t => t.replace(r.title, () => title).replace(r.why, () => why).replace(/^  .*/, () => '  ' + called(r)))};
  }

  function change({do: act, mac, what, keep, ...set}) {
    if (act === 'clear' && what === 'alerts') alerts = [];
    if (act === 'clear' && what === 'devices') {
      const kept = r => r.role || keep && (records.get(root(r.mac)).name || records.get(root(r.mac)).chosen);
      const gone = [...records.values()].filter(r => !kept(r));
      gone.forEach(r => { if (r.here) Object.assign(r, {name: '', chosen: '', same: '', auto: false}); });
      gone.forEach(r => { if (!r.here) records.delete(r.mac); });
      learning = clock() + DAY;
    }
    if (act === 'forget') members(mac).forEach(r => records.delete(r.mac));
    if (act === 'mine') alerts = alerts.map(a => a.mac === mac ? {...a, mine: set.mine} : a);
    if (act !== 'save') return;
    const r = records.get(mac), name = (set.name || '').trim();
    if (name && devices().some(d => d.mac !== root(mac) && d.name.toLowerCase() === name.toLowerCase()))
      throw new Error('Another device is already called "' + name + '". Is it the same one? Then choose it at "Same device as".');
    if (set.same_as) Object.assign(r, {same: root(set.same_as), auto: false, name: '', chosen: ''});
    else if ('same_as' in set) Object.assign(r, {same: '', auto: false});
    else { r.name = name; if ('kind' in set) r.chosen = set.kind; }
  }

  window.fetch = async (path, {body} = {}) => {
    const answer = (status, data) => new Response(JSON.stringify(data), {status, headers: {'content-type': 'application/json'}});
    const now = clock(), lastSeen = seen();
    if (path.endsWith('&since=' + lastSeen)) return answer(200, {same: true, now, lastSeen, online: true});
    try { if (body) change(JSON.parse(body)); } catch (e) { return answer(400, {error: e.message}); }
    return answer(200, {now, stamp: lastSeen, lastSeen, online: true, learning, kinds: HOME.kinds, devices: devices(), alerts: alerts.map(shownAlert),
      sensor: {...HOME.sensor, up: HOME.sensor.up + lastSeen - move(HOME.lastSeen), starts: HOME.sensor.starts.map(s => ({...s, at: move(s.at)}))}});
  };
  Object.defineProperty(window, 'localStorage', {value: {getItem: () => 'demo'}});           // no login in the demo
})();
