"use strict";

const $ = id => document.getElementById(id);
const bases = { A: 0n, C: 1n, G: 2n, T: 3n };
const format = new Intl.NumberFormat();
let records = [];
let windows = [];
let session = null;
let busy = false;

function parseSequences(text) {
    const lines = text.trim().split(/\r\n|\n|\r/).filter(line => line.trim());
    if (!lines.length) throw new Error("The DNA file is empty.");
    const fasta = lines[0].startsWith(">");
    const sequences = [];
    for (const [index, raw] of lines.entries()) {
        const line = raw.trim();
        if (fasta && line.startsWith(">")) {
            sequences.push({ name: line.slice(1).trim() || "Sequence " + (sequences.length + 1), parts: [] });
            continue;
        }
        const sequence = line.replace(/\s/g, "").toUpperCase();
        if (!/^[ACGTRYSWKMBDHVN]+$/.test(sequence)) {
            throw new Error("Use DNA base letters in each sequence (A, C, G, T or IUPAC ambiguity codes).");
        }
        if (fasta) sequences.at(-1).parts.push(sequence);
        else sequences.push({ name: "Line " + (index + 1), parts: [sequence] });
    }
    return sequences.map(({ name, parts }) => {
        if (!parts.length) throw new Error("A FASTA record is missing its sequence.");
        return { name, sequence: parts.join("") };
    });
}

function encode(sequence) {
    let value = 0n;
    for (const base of sequence) value = (value << 2n) | bases[base];
    return value.toString();
}

function status(id, message, error = false) {
    $(id).textContent = message;
    $(id).classList.toggle("error", error);
}

function syncControls() {
    $("selection").disabled = busy || Boolean(session);
    $("file").disabled = $("preset").disabled = $("selection").disabled;
    $("encrypt").disabled = busy || Boolean(session) || !windows.some(window => window.encoded !== null);
    $("discard").hidden = !session;
    $("discard").disabled = busy;
    $("query").disabled = $("decrypt").disabled = busy || !session;
}

function makeBase(base, match = false) {
    const element = document.createElement("span");
    element.className = "base base-" + base.toLowerCase() + (match ? " match" : "");
    element.textContent = base;
    return element;
}

function draw(mask = null) {
    const { sequence } = records[Number($("record").value)];
    const length = Math.min(sequence.length, 32, Math.max(1, Math.trunc(Number($("length").value)) || 1));
    const count = Math.min(16, Math.max(1, Math.trunc(Number($("count").value)) || 1));
    const lastStart = sequence.length - length + 1;
    const start = Math.min(lastStart, Math.max(1, Math.trunc(Number($("start").value)) || 1));
    const end = Math.min(lastStart, start + count - 1) + length - 1;
    $("length").max = Math.min(32, sequence.length);
    $("length").value = length;
    $("count").value = count;
    $("slider").max = $("start").max = lastStart;
    $("slider").value = $("start").value = start;
    $("end").textContent = format.format(sequence.length);
    $("span").textContent = "Bases " + format.format(start) + "–" + format.format(end);
    $("region").style.left = ((start - 1) / sequence.length * 100) + "%";
    $("region").style.width = ((end - start + 1) / sequence.length * 100) + "%";

    if (!mask && !$("result").hidden) {
        status("run-status", "Encrypt the current selection to run a query.");
    }
    windows = [];
    const positions = [];
    const matchedBases = new Set();
    const rows = document.createDocumentFragment();
    let maskIndex = 0;
    for (let offset = start; offset <= end - length + 1; offset++) {
        const pattern = sequence.slice(offset - 1, offset - 1 + length);
        const encoded = /^[ACGT]+$/.test(pattern) ? encode(pattern) : null;
        const matched = encoded !== null && mask && mask[maskIndex];
        if (encoded !== null) maskIndex++;
        windows.push({ encoded });
        const row = rows.appendChild(document.createElement("tr"));
        row.insertCell().textContent = format.format(offset);
        row.insertCell().append(...Array.from(pattern, base => makeBase(base)));
        row.insertCell().textContent = encoded === null ? "Skipped" : mask ? (matched ? "Match" : "No match") : "—";
        if (matched) {
            row.className = "match";
            positions.push(format.format(offset));
            for (let base = offset; base < offset + length; base++) matchedBases.add(base);
        }
    }
    $("windows").replaceChildren(rows);
    $("bases").replaceChildren(...Array.from(sequence.slice(start - 1, end),
        (base, index) => makeBase(base, matchedBases.has(start + index))));
    $("selection-status").textContent = maskIndex + " of " + windows.length +
        " windows can be encrypted." + (maskIndex < windows.length ? " Windows with ambiguous bases are skipped." : "");
    $("query").placeholder = length + " bases (A, C, G, T)";
    $("result").hidden = !mask;
    if (mask) {
        $("summary").textContent = positions.length + (positions.length === 1 ? " exact match" : " exact matches");
        $("matches").textContent = positions.length ? "Start bases · " + positions.join(", ") : "No matching windows in this selection.";
    }
    syncControls();
}

async function post(action, data) {
    const response = await fetch("/dna/" + action, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(data),
    });
    if (response.status === 410) throw new Error("This encrypted selection expired. Encrypt it again to run a query.");
    if (response.status === 429) throw new Error("All DNA sessions are in use. Try again after a session is complete.");
    if (!response.ok) throw new Error("The local lab could not " + action + " the selection (HTTP " + response.status + ").");
    return response.json();
}

$("file").addEventListener("change", async () => {
    const file = $("file").files[0];
    if (!file) return;
    busy = true;
    windows = [];
    $("viewer").hidden = true;
    $("result").hidden = true;
    status("run-status", "Choose a sequence and encrypt a selection to enable queries.");
    syncControls();
    try {
        if (file.size > 5 * 1024 * 1024) throw new Error("Choose a DNA file of 5 MiB or less.");
        records = parseSequences(await file.text());
        const options = document.createDocumentFragment();
        records.forEach(({ name, sequence }, index) => {
            options.append(new Option(name + " · " + format.format(sequence.length) + " bases", index));
        });
        $("record").replaceChildren(options);
        $("start").value = 1;
        $("query").value = "";
        $("viewer").hidden = false;
        status("file-status", file.name + " · " + format.format(records.length) +
            (records.length === 1 ? " sequence" : " sequences"));
        draw();
    } catch (error) {
        records = [];
        $("file").value = "";
        status("file-status", error.message, true);
    } finally {
        busy = false;
        syncControls();
    }
});

$("record").addEventListener("change", () => {
    $("start").value = 1;
    draw();
});
for (const id of ["length", "count", "start"]) $(id).addEventListener("change", () => draw());
$("slider").addEventListener("input", () => {
    $("start").value = $("slider").value;
    draw();
});
$("encrypt").addEventListener("click", async () => {
    busy = true;
    draw();
    const values = windows.flatMap(({ encoded }) => encoded === null ? [] : [encoded]);
    status("run-status", "Encrypting and uploading the selected windows…");
    try {
        const result = await post("encrypt", { preset: $("preset").value, values });
        session = result.session;
        status("run-status", "Encrypted · " + format.format(result.bytes) + " bytes. Enter a query within 5 minutes.");
    } catch (error) {
        status("run-status", error.message, true);
    } finally {
        busy = false;
        syncControls();
        if (session) $("query").focus();
    }
});

$("query-form").addEventListener("submit", async event => {
    event.preventDefault();
    if (!session || busy) return;
    const pattern = $("query").value.trim().toUpperCase();
    const length = Number($("length").value);
    if (pattern.length !== length || !/^[ACGT]+$/.test(pattern)) {
        status("run-status", "Enter exactly " + length + " bases using A, C, G or T.", true);
        return;
    }
    busy = true;
    syncControls();
    status("run-status", "Issuing the query key, retrieving ciphertext, and decoding…");
    try {
        const result = await post("decrypt", { session, query: encode(pattern) });
        draw(result.mask);
        status("run-status", "Decrypted match mask for " + pattern + ".");
    } catch (error) {
        status("run-status", error.message, true);
        if (session) post("discard", { session }).catch(() => {});
    } finally {
        session = null;
        busy = false;
        syncControls();
    }
});

$("discard").addEventListener("click", async () => {
    busy = true;
    syncControls();
    try {
        await post("discard", { session });
        status("run-status", "Encrypted selection discarded.");
    } catch (error) {
        status("run-status", error.message, true);
    } finally {
        session = null;
        busy = false;
        syncControls();
    }
});
