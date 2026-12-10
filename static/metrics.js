'use strict';
(() => {
  function aggregate(rows) {
    const times = new Map();
    for (const row of rows) {
      if (row.operation.startsWith('application_')) continue;
      const point = times.get(row.day) || {at: row.day, count: 0, duration_ms: 0, first_content_ms: 0, first_content_count: 0, errors: 0, classified: 0, rejected: 0, service_errors: 0, decode_rate_ms: 0, decode_ms: 0, decode_count: 0, output_tokens: 0, generation_tokens: 0, generation_ms: 0, aborted: 0, latency_buckets: Array(10).fill(0)};
      for (const key of Object.keys(point)) if (key !== 'at' && key !== 'latency_buckets') point[key] += Number(row.metrics[key] || 0);
      (row.metrics.latency_buckets || []).forEach((n, i) => { point.latency_buckets[i] += n; });
      times.set(row.day, point);
    }
    return [...times.values()].sort((a, b) => a.at - b.at);
  }
  function rate(tokens, ms) { return ms > 0 ? tokens * 1000 / ms : null; }
  function percentileBound(histogram, bounds) {
    const total = histogram.reduce((a, b) => a + b, 0); if (!total) return null;
    let count = 0;
    for (let i = 0; i < histogram.length; i++) { count += histogram[i]; if (count >= Math.ceil(total * .95)) return bounds[i] ?? 60000; }
    return null;
  }
  function generationRate(point) { return point.decode_ms > 0 ? point.decode_rate_ms / point.decode_ms : null; }
  if (typeof module !== 'undefined') module.exports = {aggregate, rate, percentileBound, generationRate};
  if (typeof document === 'undefined') return;
  function lineChart(target, points, series, format, interval) {
    const host = node(target); host.replaceChildren();
    const ns = 'http://www.w3.org/2000/svg';
    const svgNode = (name, attributes, text) => { const element = document.createElementNS(ns, name); for (const [key, value] of Object.entries(attributes)) element.setAttribute(key, value); if (text !== undefined) element.textContent = text; return element; };
    if (!points.length) { host.textContent = 'No measurements in this period.'; return; }
    const svg = svgNode('svg', {viewBox:'0 0 640 240', role:'img', 'aria-label':host.parentElement.querySelector('h3').textContent});
    const values = series.flatMap((item) => points.map(item.value)).filter((value) => value !== null && Number.isFinite(value));
    if (!values.length) { host.textContent = 'No reported measurements. Older requests may not include this timing.'; return; }
    const maximum = Math.max(1, ...values); const first = points[0].at, last = points[points.length - 1].at;
    const x = (at) => last === first ? 345 : 65 + (at - first) / (last - first) * 550;
    const y = (value) => 190 - value / maximum * 165;
    for (let i = 0; i <= 4; i++) { const value = maximum * i / 4; svg.append(svgNode('line', {x1:65,x2:615,y1:y(value),y2:y(value),class:'metric-grid'}), svgNode('text',{x:58,y:y(value)+4,'text-anchor':'end'},format(value))); }
    for (const at of [...new Set([first, points[Math.floor((points.length - 1) / 2)].at, last])]) svg.append(svgNode('text',{x:x(at),y:218,'text-anchor':at===last?'end':at===first?'start':'middle'},new Date(at*1000).toISOString().slice(5, interval===3600?16:10).replace('T',' ')));
    const legend = document.createElement('div'); legend.className = 'metric-legend';
    series.forEach((item, index) => {
      const color = ['#79e4ce','#f6c76b','#a9b7ff'][index % 3]; let previous = null;
      for (const point of points) {
        const value = item.value(point);
        if (value === null || !Number.isFinite(value)) { previous = null; continue; }
        if (previous && point.at - previous.at <= interval * 1.01) svg.append(svgNode('line',{x1:x(previous.at),y1:y(previous.value),x2:x(point.at),y2:y(value),stroke:color,'stroke-width':2}));
        const dot = svgNode('circle',{cx:x(point.at),cy:y(value),r:4,fill:color,tabindex:0});
        dot.append(svgNode('title',{},`${new Date(point.at*1000).toISOString()} · ${item.label}: ${format(value)} · ${point.count} requests`)); svg.append(dot); previous = {at:point.at,value};
      }
      const label = document.createElement('span'); label.style.color=color; label.textContent=item.label; legend.append(label);
    });
    host.append(svg, legend);
  }

  const node = (id) => document.getElementById(id);
  let allowed = false, generation = 0;
  const number = (value) => Number(value || 0).toLocaleString(undefined, { maximumFractionDigits: 1 });
  const seconds = (value) => `${number(value / 1000)} s`;
  function table(target, columns, rows) {
    const element = document.createElement('table');
    const head = document.createElement('thead'); const row = document.createElement('tr');
    for (const title of columns) { const cell = document.createElement('th'); cell.scope = 'col'; cell.textContent = title; row.append(cell); }
    head.append(row); element.append(head); const body = document.createElement('tbody');
    for (const values of rows) { const row = document.createElement('tr'); for (const value of values) { const cell = document.createElement('td'); cell.textContent = value; row.append(cell); } body.append(row); }
    element.append(body); node(target).replaceChildren(element);
  }
  function bars(target, rows, format) {
    const maximum = Math.max(1, ...rows.map((row) => row.value)); const list = document.createElement('div');
    for (const row of rows) {
      const item = document.createElement('div'); item.className = 'metric-bar';
      const label = document.createElement('span'); label.textContent = row.label;
      const track = document.createElement('meter'); track.min = 0; track.max = maximum; track.value = row.value; track.setAttribute('aria-label', `${row.label}: ${format(row.value)}`);
      const value = document.createElement('strong'); value.textContent = format(row.value); item.append(label, track, value); list.append(item);
    }
    node(target).replaceChildren(list);
  }
  function percentile(histogram, bounds, fraction) {
    const total = histogram.reduce((a, b) => a + b, 0); if (!total) return '—';
    let count = 0;
    for (let i = 0; i < histogram.length; i += 1) { count += histogram[i]; if (count >= Math.ceil(total * fraction)) return bounds[i] === null ? '>60 s' : `≤${seconds(bounds[i])}`; }
    return '—';
  }
  async function load() {
    if (!allowed) return;
    const current = ++generation; node('metrics-note').textContent = 'Loading performance data…';
    try {
      const data = await api(`/portal/metrics?days=${node('metrics-days').value}&model=${encodeURIComponent(node('metrics-model').value)}`);
      if (generation !== current || !allowed) return;
      const total = {count: 0, errors: 0, duration_ms: 0, first_content_ms: 0, first_content_count: 0, input_tokens: 0, output_tokens: 0, usage_count: 0};
      const histogram = Array(10).fill(0), days = new Map(), models = new Map(), phases = new Map();
      let applications = 0;
      for (const row of data.summaries) {
        const metrics = row.metrics;
        if (row.operation.startsWith('application_')) {
          applications += metrics.count;
          for (const [name, ms] of Object.entries(metrics.phases_ms || {})) { const phase = phases.get(name) || {ms: 0, count: 0}; phase.ms += ms; phase.count += metrics.phase_counts?.[name] || metrics.count; phases.set(name, phase); }
        } else {
          for (const key of Object.keys(total)) total[key] += Number(metrics[key] || 0);
          metrics.latency_buckets.forEach((value, index) => { histogram[index] += value; });
          const day = new Date(row.day * 1000).toISOString().slice(0, 10); const daily = days.get(day) || {count: 0, ms: 0}; daily.count += metrics.count; daily.ms += metrics.duration_ms; days.set(day, daily);
        }
        const key = `${row.model} · ${row.operation} · ${row.policy}`; const model = models.get(key) || {count: 0, errors: 0, ms: 0, tokens: 0, generation: 0, usage: 0};
        model.count += metrics.count; model.errors += metrics.errors; model.ms += metrics.duration_ms; model.tokens += metrics.generation_tokens; model.generation += metrics.generation_ms; model.usage += metrics.usage_count; models.set(key, model);
      }
      const classified = data.summaries.filter((row) => !row.operation.startsWith('application_')).reduce((sum, row) => sum + (row.metrics.classified || 0), 0);
      const summed = (name) => data.summaries.filter((row) => !row.operation.startsWith('application_')).reduce((sum, row) => sum + Number(row.metrics[name] || 0), 0);
      const decodeRate = generationRate({decode_rate_ms:summed('decode_rate_ms'),decode_ms:summed('decode_ms')});
      const cards = [ ['Requests', number(total.count)], ['Average response', total.count ? seconds(total.duration_ms / total.count) : '—'], ['P95 response (bucket)', percentile(histogram, data.latency_upper_bounds_ms, .95)], ['First content', total.first_content_count ? seconds(total.first_content_ms / total.first_content_count) : '—'], ['Service failure rate · 5xx / upstream', total.count && classified === total.count ? `${number(summed('service_errors') / total.count * 100)}%` : 'Unknown'], ['Rejected requests · 4xx', `${number(summed('rejected'))} / ${number(classified)} classified`], ['Non-success responses · all types', total.count ? `${number(total.errors / total.count * 100)}%` : '—'], ['Avg generation tokens/sec · server reported', decodeRate === null ? 'Unknown' : number(decodeRate)], ['Generation timing coverage', `${number(summed('decode_count'))} / ${number(total.count)} requests`], ['Reported output tokens', number(total.output_tokens)] ];
      node('metrics-cards').replaceChildren(...cards.map(([label, value]) => { const card = document.createElement('article'); const title = document.createElement('p'); title.textContent = label; const content = document.createElement('strong'); content.textContent = value; card.append(title, content); return card; }));
      const points = aggregate(data.series || data.summaries), interval = data.series_interval_seconds || 86400;
      const chart = (id, series, format) => lineChart(id, points, series, format, interval);
      chart('metrics-volume', [{label:'Requests',value:p=>p.count}], number);
      chart('metrics-latency', [{label:'Average',value:p=>p.count?p.duration_ms/p.count:null}], seconds);
      chart('metrics-first', [{label:'First content',value:p=>p.first_content_count?p.first_content_ms/p.first_content_count:null}], seconds);
      chart('metrics-errors', [{label:'Service failures',value:p=>p.classified===p.count?p.service_errors/p.count*100:null},{label:'4xx rejections',value:p=>p.classified===p.count?p.rejected/p.count*100:null}], value=>`${number(value)}%`);
      chart('metrics-throughput', [{label:'Model generation',value:p=>generationRate(p)},{label:'End to end',value:p=>rate(p.generation_tokens,p.generation_ms)}], number);
      chart('metrics-tokens', [{label:'Output tokens',value:p=>p.output_tokens}], number);
      chart('metrics-aborted', [{label:'Aborted responses',value:p=>p.aborted}], number);
      chart('metrics-p95', [{label:'P95 upper bucket',value:p=>percentileBound(p.latency_buckets,data.latency_upper_bounds_ms)}], value=>value>=60000?'≥60 s':seconds(value));
      bars('metrics-phases', [...phases].map(([label, phase]) => ({label, value: phase.ms / phase.count})), seconds);
      table('metrics-models', ['Model · operation · policy', 'Requests', 'Average', 'Non-success', 'Output tokens/s (end to end)', 'Usage coverage'], [...models].map(([label, value]) => [label, number(value.count), seconds(value.ms / value.count), number(value.errors), value.generation ? number(value.tokens * 1000 / value.generation) : 'Unknown', `${number(value.usage / value.count * 100)}%`]));
      table('metrics-requests', ['Time (UTC)', 'Source / model / operation', 'Status', 'Response', 'First content', 'Redacted prompt / EQL', 'Request ID / parent'], data.details.map((row) => [new Date(row.at * 1000).toISOString(), `${row.source} / ${row.model} / ${row.operation}`, `${row.status} · ${row.outcome}`, seconds(row.duration_ms), row.first_content_ms === null ? '—' : seconds(row.first_content_ms), [row.prompt, row.eql ? `EQL: ${row.eql}` : ''].filter(Boolean).join('\n\n') || '(structured request; values omitted)', [row.id, row.parent_request_id].filter(Boolean).join('\n')]));
      if (!node('metrics-model').value) {
        const values = [...new Set([...node('model').options].map((option) => option.value).concat(data.summaries.map((row) => row.model)))].sort(); node('metrics-model').replaceChildren(new Option('All models', ''), ...values.map((value) => new Option(value, value)));
      }
      node('metrics-note').textContent = `${data.available === false ? "Telemetry is unavailable; inference remains active. " : ""}${number(data.retention.detail_rows)} retained request details. ${number(data.unreadable_details || 0)} unreadable details omitted. ${number(data.dropped_since_start)} queue drops and ${number(data.write_errors_since_start)} database errors since restart. Percentiles use latency buckets. Token rates use reported output tokens divided by total gateway duration. Usage remains unknown when the provider omits it. Charts cover gateway requests, including tests. Hourly points use retained details (7 days / 25,000 rows); incomplete retained days are omitted, so chart totals can differ from cards. P95 values above 60 seconds are clipped and labelled. daily points use 90-day summaries. Missing intervals are gaps, not zero traffic. Service failures (5xx / upstream) and rejections (4xx) are separate. Older incomplete status splits remain unknown. Generation rate uses server-reported decode timing; older requests have no decode timing. Duration includes gateway and model work. ${number(applications)} application traces are separate and client reported.`;
    } catch (error) { if (generation === current) node('metrics-note').textContent = error.message; }
  }
  window.addEventListener('portal-identity', (event) => { allowed = event.detail.admin; node('metrics-tab').hidden = !allowed; });
  window.addEventListener('portal-logout', () => { generation += 1; allowed = false; node('metrics-tab').hidden = true; for (const id of ['metrics-cards', 'metrics-volume', 'metrics-latency', 'metrics-models', 'metrics-requests', 'metrics-phases', 'metrics-first', 'metrics-errors', 'metrics-throughput', 'metrics-tokens', 'metrics-aborted', 'metrics-p95']) node(id).replaceChildren(); node('metrics-note').textContent = ''; node('metrics-model').replaceChildren(new Option('All models', '')); });
  allowed = typeof signedIn === 'boolean' && signedIn && !node('admin-tab').hidden;
  node('metrics-tab').hidden = !allowed;
  node('metrics-tab').addEventListener('click', load);
  node('metrics-filter').addEventListener('submit', (event) => { event.preventDefault(); load(); });
})();
