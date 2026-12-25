const $ = (id) => document.getElementById(id),
  esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;"),
  say = (n) => n.toLocaleString("en-US");
let data, rows, pick, pinned, hints, more;

async function begin() {
  const raw = Uint8Array.from(atob(PACKED), (c) => c.charCodeAt(0));
  data = await new Response(new Blob([raw]).stream().pipeThrough(new DecompressionStream("gzip"))).json();
  rows = unpack(data);
  pick = { kind: null, where: null, who: null, words: "" };
  pinned = QUESTIONS.map(() => null);
  hints = new Set();
  more = 40;
  draw();
}
const LABEL = { kind: "What kind of thing?", where: "Which computer?", who: "Whose account?" };
function choices(name, options, read) {
  const left = narrow(rows, pick, name),
    count = new Map();
  for (const r of left) count.set(read(r), (count.get(read(r)) ?? 0) + 1);
  $(name + "s").innerHTML = `<b>${LABEL[name]}</b>` + options.map(([value, text], i) => `<button data-i="${i}" aria-pressed="${pick[name] === value}" ${count.has(value) || pick[name] === value ? "" : "disabled"}>${esc(text)}<span>(${say(count.get(value) ?? 0)})</span></button>`).join("");
  for (const b of $(name + "s").querySelectorAll("button"))
    b.onclick = () => {
      const value = options[b.dataset.i][0];
      pick[name] = pick[name] === value ? null : value;
      more = 40;
      draw();
      $(name + "s").querySelector(`[data-i="${b.dataset.i}"]`).focus();
    };
}
function draw(note = "") {
  choices("kind", data.kinds.map((k, i) => [i, k]), (r) => r.kind);
  choices("where", data.wheres.map((w) => [w, w]), (r) => r.where);
  choices("who", data.whos.map((w) => [w, w]), (r) => r.who);
  const left = narrow(rows, pick);
  $("left").textContent = `${say(left.length)} left`;
  $("sum").textContent = left.length > 60 ? "Keep narrowing it down." : left.length ? "Few enough to read." : "Nothing matches. Take something off.";
  pile(left);
  $("list").innerHTML =
    left.slice(0, more).map((r) => `<li><time>${clock(data.start, r.at).slice(3)}</time><div><p>${esc(r.text)}</p><small>${r.where}, ${r.who === "Not recorded" ? "account not recorded" : r.who} (event ${r.code})</small></div><button data-id="${r.id}">Pin it</button></li>`).join("") +
    (left.length > more ? `<li style="display:block"><button id="more">Show ${Math.min(40, left.length - more)} more</button></li>` : "");
  for (const b of $("list").querySelectorAll("[data-id]")) b.onclick = () => pin(rows[b.dataset.id]);
  if ($("more")) $("more").onclick = () => ((more += 40), draw());
  board(note);
}
function pin(record) {
  const q = answers(record);
  if (q < 0) return board("That did happen, but it doesn’t answer any of these.");
  if (pinned[q]) return board("You’ve already proved that one.");
  pinned[q] = record;
  draw();
  if (pinned.every(Boolean)) finish();
}
function board(note = "") {
  $("board").innerHTML =
    QUESTIONS.map((q, i) => `<div class="pin ${pinned[i] ? "done" : ""}"><h3>${q.ask}</h3>${pinned[i] ? `<q>${clock(data.start, pinned[i].at).slice(3)} ${esc(pinned[i].text)}</q><p>${q.told}</p>` : hints.has(i) ? `<p>${q.hint}</p>` : `<div><button class="hint" data-i="${i}">Give me a hint</button></div>`}</div>`).join("") + (note ? `<p id="no">${note}</p>` : "");
  for (const b of $("board").querySelectorAll(".hint")) b.onclick = () => (hints.add(+b.dataset.i), board());
}

/* Every record is a dot. Seconds go across, and the dots pile up. */
function pile(left) {
  const canvas = $("pile"),
    css = canvas.parentElement.clientWidth - 48,
    dpr = Math.min(2, devicePixelRatio || 1),
    slots = 64,
    wide = css / slots,
    dot = css < 500 ? 1.25 : 1.55,
    across = Math.max(2, Math.floor((wide - 2) / dot)),
    tops = Array(slots).fill(0),
    on = new Set(left.map((r) => r.id)),
    place = new Map();
  for (const r of rows) {
    const s = Math.min(slots - 1, Math.floor(r.at / 1000));
    place.set(r.id, [s, tops[s]++]);
  }
  const high = Math.ceil(Math.max(...tops) / across) * dot + 34;
  canvas.width = css * dpr;
  canvas.height = high * dpr;
  const pen = canvas.getContext("2d");
  pen.scale(dpr, dpr);
  const spot = (id) => {
    const [s, n] = place.get(id);
    return [s * wide + 1 + (n % across) * dot, high - 26 - (Math.floor(n / across) + 1) * dot];
  };
  pen.fillStyle = "#ddd5c4";
  for (const r of rows) if (!on.has(r.id)) pen.fillRect(...spot(r.id), dot - 0.3, dot - 0.3);
  const few = left.length < 300;
  pen.fillStyle = "#d3202a";
  for (const r of left) {
    const [x, y] = spot(r.id);
    if (few) (pen.beginPath(), pen.arc(x + 1, y + 1, 4.5, 0, 7), pen.fill());
    else pen.fillRect(x, y, dot - 0.3, dot - 0.3);
  }
  pen.fillStyle = "#1e1a17";
  pen.font = "600 15px Text";
  for (let s = 0; s < 60; s += css < 500 ? 20 : 10) pen.fillText(s ? `${s} s` : "0", s * wide + 3, high - 7);
  canvas.setAttribute("aria-label", `${say(left.length)} of ${say(rows.length)} records match, spread over 64 seconds`);
}

function finish() {
  const by = (test) => rows.find(test),
    order = by((r) => QUESTIONS[2].proof(r)),
    typed = by((r) => QUESTIONS[1].proof(r)),
    made = by((r) => r.code === 4720),
    refused = by((r) => r.code === 4724),
    gone = by((r) => r.code === 4726),
    line = (r, text) => `<li><b>${clock(data.start, r.at)}</b><span>${text}</span></li>`;
  $("end").hidden = false;
  $("end").innerHTML = `<h2>The backdoor lasted ${gone.at - made.at} milliseconds</h2><ol>${[
    line(order, "Somebody using pgustavo’s account on Computer 5 sends an order to Computer 6."),
    line(typed, "Computer 6 follows it and starts making an account called backdoor."),
    line(made, "The account exists."),
    line(refused, "It needs a password. Windows refuses the one it’s given."),
    line(gone, "With no password, the program gives up and deletes the account it just made."),
  ].join("")}</ol><p>So the break-in didn’t leave a way back in. But someone was using pgustavo’s account to send orders to another computer. In a real office you’d change that password first, then find out who was sitting at Computer 5.</p>`;
  $("end").scrollIntoView({ block: "center", behavior: matchMedia("(prefers-reduced-motion:reduce)").matches ? "auto" : "smooth" });
}
$("words").oninput = () => ((pick.words = $("words").value), (more = 40), draw());
$("clear").onclick = () => (($("words").value = ""), (pick = { kind: null, where: null, who: null, words: "" }), draw());
let width = innerWidth;
addEventListener("resize", () => innerWidth !== width && ((width = innerWidth), pile(narrow(rows, pick))));
begin();
