// Reading the packed records, narrowing them down, and knowing which ones prove what.

/** Columns back into rows. */
export function unpack(data) {
  let at = 0;
  return data.at.map((gap, i) => ({ id: i, at: (at += gap), where: data.wheres[data.where[i]], who: data.whos[data.who[i]], kind: data.kind[i], code: data.code[i], text: data.texts[data.text[i]] }));
}

/** Keep the rows that match every choice. `skip` leaves one choice out, to count what each of its options would show. */
export function narrow(rows, { kind = null, where = null, who = null, words = "" }, skip = "") {
  const find = words.toLowerCase().split(/\s+/).filter(Boolean);
  return rows.filter((r) => (skip === "kind" || kind === null || r.kind === kind) && (skip === "where" || where === null || r.where === where) && (skip === "who" || who === null || r.who === who) && find.every((w) => r.text.toLowerCase().includes(w)));
}

export const QUESTIONS = [
  {
    ask: "What’s the secret account called?",
    hint: "Look at “An account changed”. There are only a handful.",
    proof: (r) => r.code === 4720,
    told: "The account is called backdoor.",
  },
  {
    ask: "What was typed on that computer to make it?",
    hint: "Accounts get made by programs. Look at the programs that started on the same computer just before.",
    proof: (r) => r.kind === 0 && r.where === "Computer 6" && r.text.includes("/add backdoor"),
    told: "“net user /add” makes a new account. paw0rd1 was meant to be its password.",
  },
  {
    ask: "Which computer did the order come from?",
    hint: "The program on Computer 6 was started by WmiPrvSE, which runs orders sent from other computers. Search for the account’s name everywhere.",
    proof: (r) => r.kind === 0 && r.where === "Computer 5" && r.text.includes("/node:WORKSTATION6"),
    told: "Somebody at Computer 5 told Computer 6 to do it, using pgustavo’s account.",
  },
  {
    ask: "Is the account still there?",
    hint: "Go back to “An account changed” and read what happened right after it was made.",
    proof: (r) => r.code === 4726,
    told: "It’s gone. It lasted three thousandths of a second.",
  },
];

/** Which question a record answers, or -1. */
export const answers = (record) => QUESTIONS.findIndex((q) => q.proof(record));

/** Clock time for a moment, to the thousandth. */
export function clock(start, at) {
  return new Date(Date.parse(start) + at).toISOString().slice(11, 23);
}
