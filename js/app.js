// DRYAD authenticator sheet generator. Loaded by index.html.
//
// A classic script, not a module: browsers refuse to load module scripts over
// file://, and the page should still work when opened straight from disk.
// The IIFE keeps every name here off window.
'use strict';

(function main() {
  // 1988-era NATO/ICAO spelling alphabet, as printed on the original lists.
  const WORDS = [
    'ALFA', 'BRAVO', 'CHARLIE', 'DELTA', 'ECHO', 'FOXTROT', 'GOLF', 'HOTEL',
    'INDIA', 'JULIETT', 'KILO', 'LIMA', 'MIKE', 'NOVEMBER', 'OSCAR', 'PAPA',
    'QUEBEC', 'ROMEO', 'SIERRA', 'TANGO', 'UNIFORM', 'VICTOR', 'WHISKEY',
    'XRAY', 'YANKEE', 'ZULU'
  ];

  const MONTHS = [
    'JANUARY', 'FEBRUARY', 'MARCH', 'APRIL', 'MAY', 'JUNE',
    'JULY', 'AUGUST', 'SEPTEMBER', 'OCTOBER', 'NOVEMBER', 'DECEMBER'
  ];

  const MONTHS_SHORT = [
    'JAN', 'FEB', 'MAR', 'APR', 'MAY', 'JUN',
    'JUL', 'AUG', 'SEP', 'OCT', 'NOV', 'DEC'
  ];

  const MONTHS_PER_SHEET = 6;

  const NO_WEB_CRYPTO_MESSAGE =
    'This browser exposes no Web Crypto API, so no sheet can be derived. ' +
    'Open the file in a current browser, or serve it over http://localhost ' +
    'instead of double-clicking it.';

  const el = {
    year: document.getElementById('year'),
    designator: document.getElementById('designator'),
    seed: document.getElementById('seed'),
    output: document.getElementById('output'),
    summary: document.getElementById('summary'),
    error: document.getElementById('error'),
    generate: document.getElementById('generate'),
    random: document.getElementById('random'),
    print: document.getElementById('print'),
    printEnvelope: document.getElementById('print-envelope'),
    download: document.getElementById('download')
  };

  // ---- key derivation and keystream ---------------------------------------
  //
  // The sheet must be reproducible from the seed yet unpredictable without it,
  // which is exactly what a keyed PRF gives: PBKDF2 stretches the seed into a
  // 256-bit key, and HMAC-SHA-256 in counter mode expands that key into the
  // word stream. Observing part of a sheet reveals nothing about the rest.
  //
  // Everything in this section, and the order of draws in generateYear(), fixes
  // which sheet a seed produces. Changing any of it changes every sheet ever
  // issued from a seed, so treat it as frozen.

  const PBKDF2_ITERATIONS = 600000;   // OWASP's PBKDF2-HMAC-SHA-256 guidance
  const BLOCK_BYTES = 32;             // SHA-256 output
  const BATCH_BLOCKS = 64;            // 2 KB of keystream per refill

  const encoder = new TextEncoder();

  function utf8(text) {
    return encoder.encode(text);
  }

  function hasWebCrypto() {
    return typeof crypto !== 'undefined' && !!crypto.subtle &&
      typeof crypto.subtle.deriveBits === 'function';
  }

  // Stretching does not make a guessable seed safe — it only raises the cost of
  // each guess from nothing to ~50ms. Seed entropy is what carries the security.
  async function deriveKey(seedText, year) {
    const base = await crypto.subtle.importKey(
      'raw', utf8(seedText), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({
      name: 'PBKDF2',
      salt: utf8(`authenticator-list|v1|${year}`),
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256'
    }, base, 256);
    return crypto.subtle.importKey(
      'raw', bits, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  }

  // Each label is an independent stream off the same key, so the daily words,
  // the envelope's test words, and the designator never disturb one another.
  async function createByteSource(hmacKey, label) {
    let buf = new Uint8Array(0);
    let pos = 0;
    let counter = 0;

    async function refill() {
      const jobs = [];
      for (let i = 0; i < BATCH_BLOCKS; i++, counter++) {
        jobs.push(crypto.subtle.sign('HMAC', hmacKey, utf8(`${label}|${counter}`)));
      }
      const blocks = await Promise.all(jobs);
      buf = new Uint8Array(blocks.length * BLOCK_BYTES);
      blocks.forEach((block, index) => {
        buf.set(new Uint8Array(block), index * BLOCK_BYTES);
      });
      pos = 0;
    }

    return {
      async next() {
        if (pos >= buf.length) await refill();
        return buf[pos++];
      }
    };
  }

  // 256 is not a multiple of 26, so the top 22 byte values are discarded rather
  // than folded in — taking a raw byte modulo 26 would over-weight A through V.
  function makeSampler(alphabetLength) {
    const limit = alphabetLength * Math.floor(256 / alphabetLength);
    return async function sample(source) {
      for (;;) {
        const byte = await source.next();
        if (byte < limit) return byte % alphabetLength;
      }
    };
  }

  const sampleWord = makeSampler(WORDS.length);
  const sampleLetter = makeSampler(26);

  // ---- calendar -----------------------------------------------------------

  function isLeapYear(year) {
    return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  }

  function daysInMonth(year, monthIndex) {
    const lengths = [31, isLeapYear(year) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    return lengths[monthIndex];
  }

  // ---- generation ---------------------------------------------------------

  async function drawPair(source, used, allowSameWord) {
    // 650 distinct two-different-word pairs exist; a month needs at most 62.
    for (let attempt = 0; attempt < 5000; attempt++) {
      const a = WORDS[await sampleWord(source)];
      const b = WORDS[await sampleWord(source)];
      if (a === b && !allowSameWord) continue;
      const key = `${a} ${b}`;
      if (used[key]) continue;
      used[key] = true;
      return key;
    }
    throw new Error('Unable to draw a unique word pair');
  }

  async function generateYear(hmacKey, year) {
    const daily = await createByteSource(hmacKey, 'daily-words');
    const months = [];
    // Every pair drawn in each month, so the test words can be kept clear of them.
    const usedByMonth = [];

    for (let m = 0; m < 12; m++) {
      // Uniqueness is scoped per month: no pair repeats within a month, across
      // both the authenticate and verification columns.
      const used = Object.create(null);
      const days = [];
      for (let d = 1; d <= daysInMonth(year, m); d++) {
        days.push({
          day: d,
          authenticate: await drawPair(daily, used, false),
          verification: await drawPair(daily, used, false)
        });
      }
      usedByMonth.push(used);
      months.push({ name: MONTHS[m], short: MONTHS_SHORT[m], days });
    }

    // The envelope's test authenticator words: one pair per month, drawn from a
    // separate stream so the daily list above is unaffected by their existence.
    // They must not collide with any real pair in that month, or a test word
    // would authenticate as a live one. Unlike the daily list these may pair a
    // word with itself (the originals show e.g. ROMEO ROMEO).
    const testSource = await createByteSource(hmacKey, 'test-words');
    for (let m = 0; m < 12; m++) {
      months[m].test = {
        authenticate: await drawPair(testSource, usedByMonth[m], true),
        verification: await drawPair(testSource, usedByMonth[m], true)
      };
    }

    return months;
  }

  async function deriveDesignator(hmacKey) {
    const source = await createByteSource(hmacKey, 'designator');
    const letters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    return letters[await sampleLetter(source)] + letters[await sampleLetter(source)];
  }

  // ---- rendering ----------------------------------------------------------

  function elem(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function renderColumn(month, field) {
    const col = elem('div');
    month.days.forEach((entry) => {
      const row = elem('div', 'row');
      row.appendChild(elem('span', 'num', String(entry.day)));
      row.appendChild(document.createTextNode(entry[field]));
      col.appendChild(row);
    });
    return col;
  }

  function renderMonth(month, year) {
    const wrap = elem('div', 'month');
    wrap.appendChild(elem('div', 'month-name', `${month.name} ${year}`));

    const heads = elem('div', 'col-heads');
    heads.appendChild(elem('span', null, 'AUTHENTICATE'));
    heads.appendChild(elem('span', null, 'VERIFICATION'));
    wrap.appendChild(heads);

    const rows = elem('div', 'rows');
    rows.appendChild(renderColumn(month, 'authenticate'));
    rows.appendChild(renderColumn(month, 'verification'));
    wrap.appendChild(rows);

    return wrap;
  }

  function renderSheet(months, year, designator, sheetNumber, sheetCount) {
    const sheet = elem('div', 'sheet');

    sheet.appendChild(elem('div', 'fouo', 'For Official Use Only'));

    const head = elem('div', 'sheet-head');
    head.appendChild(elem('div', 'sheet-id', `SHEET ${sheetNumber} OF ${sheetCount}`));
    const title = elem('div', 'sheet-title');
    title.appendChild(elem('div', 't1', `AUTHENTICATOR LIST  ${designator}`));
    title.appendChild(elem('div', null,
      `${months[0].name} – ${months[months.length - 1].name} ${year}`));
    head.appendChild(title);
    sheet.appendChild(head);

    const grid = elem('div', 'months');
    months.forEach((month) => {
      grid.appendChild(renderMonth(month, year));
    });
    sheet.appendChild(grid);

    const foot = elem('div', 'sheet-foot');
    foot.appendChild(elem('div', 'page', `EDITION ${designator}`));
    foot.appendChild(elem('div', 'fouo', 'For Official Use Only'));
    // Empty third cell balances the grid so the middle label stays centred.
    foot.appendChild(elem('div', 'page', ''));
    sheet.appendChild(foot);

    return sheet;
  }

  // ---- envelope face ------------------------------------------------------

  function renderStep(number, blocks) {
    const step = elem('div', 'env-step');
    step.appendChild(elem('div', 'n', `${number}.`));
    const body = elem('div');
    blocks.forEach((block) => {
      const p = elem('p', block.className || null);
      if (block.lead) {
        p.appendChild(elem('span', 'env-caps', block.lead));
        p.appendChild(document.createTextNode(block.text || ''));
      } else {
        p.textContent = block.text;
      }
      body.appendChild(p);
    });
    step.appendChild(body);
    return step;
  }

  function renderTestTable(months, year) {
    const table = elem('table', 'env-table');

    const thead = document.createElement('thead');
    const headRow = document.createElement('tr');
    headRow.appendChild(elem('th', 'm', ''));
    headRow.appendChild(elem('th', 'y', ''));
    headRow.appendChild(elem('th', 'auth', 'AUTHENTICATE'));
    headRow.appendChild(elem('th', null, 'VERIFICATION'));
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = document.createElement('tbody');
    months.forEach((month) => {
      const row = document.createElement('tr');
      row.appendChild(elem('td', 'm', month.short));
      row.appendChild(elem('td', 'y', String(year)));
      row.appendChild(elem('td', 'auth', month.test.authenticate));
      row.appendChild(elem('td', null, month.test.verification));
      tbody.appendChild(row);
    });
    table.appendChild(tbody);

    return table;
  }

  function renderEnvelope(months, year) {
    const env = elem('div', 'envelope');

    env.appendChild(elem('div', 'env-title', 'Authenticator List'));

    env.appendChild(elem('div', 'env-effective', `Effective Jan through Dec ${year}`));
    env.appendChild(elem('div', 'env-fouo', 'For Official Use Only'));

    env.appendChild(elem('div', 'env-h', 'INSTRUCTIONS'));

    env.appendChild(renderStep(1, [{
      text: 'DO NOT OPEN UNTIL NEEDED TO AUTHENTICATE ACTUAL EMERGENCY MESSAGES.',
      className: 'env-caps'
    }]));

    env.appendChild(renderStep(2, [
      { text: 'FOR ACTUAL EMERGENCY MESSAGES:', className: 'env-caps' },
      { text: 'Note the authentication words received in the message, e.g., ALFA GOLF. ' +
              'Open this envelope, proceed down the column of the current month to ' +
              'the appropriate day noted in the message and compare the words received ' +
              'in the message against the Authenticator List. If they match, you have ' +
              'an authentic message.' },
      { text: 'If they do not match, do not act on the message and do not relay it. ' +
              'Report it to Net Control and to your Radio Officer or Emergency ' +
              'Coordinator.' }
    ]));

    env.appendChild(renderStep(3, [
      { text: 'FOR TEST MESSAGES:', className: 'env-caps' },
      { text: 'TEST AUTHENTICATOR WORDS ARE LISTED BELOW.', className: 'env-caps' },
      { text: 'Note the authentication words received in the message, e.g., ' +
              `${months[0].test.verification}. Compare the test authenticator words and ` +
              'the month received in the message against the words listed below. If they ' +
              'match, you have an authentic test message.' }
    ]));

    env.appendChild(elem('div', 'env-h', 'TEST AUTHENTICATOR WORDS'));
    env.appendChild(renderTestTable(months, year));

    env.appendChild(renderStep(4, [{
      lead: 'Members',
      text: '—Keep this envelope sealed and stow it in your go-kit or station ' +
            'binder at your assigned operating position, and bring it to every ' +
            'activation, drill and exercise. It authenticates activation, ' +
            'termination and test traffic passed on nets by your served ' +
            'agency, by Net Control, or by your Radio Officer or Emergency ' +
            'Coordinator.'
    }]));

    env.appendChild(renderStep(5, [{
      lead: 'Accountability',
      text: '—This list is issued to you personally. Do not copy, photograph, ' +
            'or read any part of it over the air. Report a lost, damaged or ' +
            'prematurely opened envelope to your Radio Officer at once so the ' +
            'edition can be replaced, and destroy the sheet once it is ' +
            'superseded or expired.'
    }]));

    env.appendChild(elem('div', 'env-spacer'));
    env.appendChild(elem('p', 'env-note',
      '(NET CONTROL STATIONS\u2003Place this envelope in the pocket of your SOPs.)'));

    return env;
  }

  // The face prints straight onto the envelope, so anything past the safe area
  // is lost — there is no second page for it to spill onto. Rather than trust a
  // hand-tuned type size to hold for every year and every draw of test words,
  // measure the laid-out face and step the size down until it demonstrably fits.

  const ENV_BASE_PT = 8;
  const ENV_MIN_PT = 6.4;   // below this the face stops being readable at arm's length
  const CSS_PX_PER_IN = 96; // fixed by the CSS spec, independent of the device

  // A print dialog is free to ignore the @page margin and substitute the
  // driver's own, which on envelope stock is often larger. That bites on both
  // axes: a shorter page has less room, and a narrower one rewraps the
  // justified text into more lines, making the face taller than it measured at
  // the nominal width. So the fit is judged against a page this much tighter on
  // every edge — a driver that overshoots by up to this much still yields one
  // envelope instead of two.
  const ENV_MARGIN_TOLERANCE_IN = 0.15;

  // The elastic spacer stretches to push the closing note to the bottom of the
  // face, so the last block's position says nothing about how tall the content
  // actually is. Collapse the spacer, narrow the box to the worst case, and
  // measure the natural height — then put everything back.
  function envNaturalHeight(env, squeezePx) {
    const spacer = env.querySelector('.env-spacer');
    const prevHeight = env.style.height;
    const prevWidth = env.style.width;
    const prevFlex = spacer ? spacer.style.flex : '';

    const cs = getComputedStyle(env);
    // Padding is declared in inches, so narrowing the box leaves it untouched.
    const padY = parseFloat(cs.paddingTop) + parseFloat(cs.paddingBottom);

    env.style.height = 'auto';
    env.style.width = `${env.getBoundingClientRect().width - squeezePx * 2}px`;
    if (spacer) spacer.style.flex = '0 0 auto';

    const natural = env.getBoundingClientRect().height - padY;

    env.style.height = prevHeight;
    env.style.width = prevWidth;
    if (spacer) spacer.style.flex = prevFlex;
    return natural;
  }

  // Every size on the face is em-relative, so the whole thing scales off this
  // one property. Must run with the node already in the document.
  function fitEnvelope(env) {
    const cs = getComputedStyle(env);
    const squeeze = ENV_MARGIN_TOLERANCE_IN * CSS_PX_PER_IN;
    const available = env.getBoundingClientRect().height -
      parseFloat(cs.paddingTop) - parseFloat(cs.paddingBottom) - squeeze * 2;

    let size = ENV_BASE_PT;
    env.style.fontSize = `${size}pt`;
    while (size > ENV_MIN_PT && envNaturalHeight(env, squeeze) > available) {
      size = Math.round((size - 0.1) * 10) / 10;
      env.style.fontSize = `${size}pt`;
    }
    return { size, overflow: envNaturalHeight(env, squeeze) - available };
  }

  // ---- plain-text export --------------------------------------------------

  function toText(months, year, designator) {
    const lines = [];
    lines.push('FOR OFFICIAL USE ONLY');
    lines.push('');
    lines.push(`AUTHENTICATOR LIST  ${designator}   ${year}`);
    lines.push('');
    lines.push('TEST AUTHENTICATOR WORDS');
    lines.push('  MONTH  AUTHENTICATE          VERIFICATION');
    months.forEach((month) => {
      lines.push(`  ${month.short}    ${month.test.authenticate.padEnd(20)}  ${month.test.verification}`);
    });
    lines.push('');

    months.forEach((month) => {
      lines.push(`${month.name} ${year}`);
      lines.push('  DAY  AUTHENTICATE          VERIFICATION');
      month.days.forEach((entry) => {
        lines.push(`  ${String(entry.day).padStart(3)}  ${entry.authenticate.padEnd(20)}  ${entry.verification}`);
      });
      lines.push('');
    });

    lines.push('FOR OFFICIAL USE ONLY');
    lines.push('');
    return lines.join('\n');
  }

  // ---- state --------------------------------------------------------------

  let current = null;
  let lastAutoDesignator = null;

  // Key derivation is async, so a second request can land mid-run; only the
  // newest run may touch the page.
  let runToken = 0;

  function readYear() {
    let year = parseInt(el.year.value, 10);
    if (!Number.isFinite(year) || year < 1900 || year > 2999) {
      year = new Date().getFullYear();
      el.year.value = String(year);
    }
    return year;
  }

  // Only overwrite the field while it is empty or still holds a value we put
  // there — anything the user typed themselves stays put.
  function syncDesignator(autoDesignator) {
    const value = el.designator.value.trim();
    if (value === '' || value === lastAutoDesignator) {
      el.designator.value = autoDesignator;
      lastAutoDesignator = autoDesignator;
    }
  }

  function setBusy(busy) {
    el.generate.disabled = busy;
    el.generate.textContent = busy ? 'Deriving key…' : 'Generate sheet';
  }

  function showError(message) {
    el.error.textContent = message;
    el.error.hidden = false;
  }

  async function generate() {
    // Checked first: randomSeed() below needs the same crypto object.
    if (!hasWebCrypto()) {
      showError(NO_WEB_CRYPTO_MESSAGE);
      return;
    }

    const year = readYear();
    let seedText = el.seed.value;
    if (seedText.trim() === '') {
      seedText = randomSeed();
      el.seed.value = seedText;
    }

    const token = ++runToken;
    el.error.hidden = true;
    setBusy(true);
    try {
      const hmacKey = await deriveKey(seedText, year);
      const autoDesignator = await deriveDesignator(hmacKey);
      const months = await generateYear(hmacKey, year);
      if (token !== runToken) return;

      syncDesignator(autoDesignator);
      const designator = el.designator.value.trim().toUpperCase();
      el.designator.value = designator;

      current = { months, year, designator, seed: seedText };
      render();
    } catch (err) {
      if (token === runToken) {
        showError(`Could not generate the sheet: ${err?.message ?? err}`);
      }
    } finally {
      if (token === runToken) setBusy(false);
    }
  }

  function render() {
    if (!current) return;

    const sheetCount = Math.ceil(12 / MONTHS_PER_SHEET);
    const frag = document.createDocumentFragment();
    for (let s = 0; s < sheetCount; s++) {
      const slice = current.months.slice(s * MONTHS_PER_SHEET, (s + 1) * MONTHS_PER_SHEET);
      frag.appendChild(renderSheet(slice, current.year, current.designator, s + 1, sheetCount));
    }

    const caption = elem('p', 'env-caption no-print',
      'Envelope face — prints directly on a #10 envelope, 4⅛ × 9½ in, fed short edge first');
    frag.appendChild(caption);
    const wrap = elem('div', 'env-wrap');
    const envelope = renderEnvelope(current.months, current.year);
    wrap.appendChild(envelope);
    frag.appendChild(wrap);

    el.output.textContent = '';
    el.output.appendChild(frag);

    // Only measurable once the envelope is in the document and laid out.
    const fit = fitEnvelope(envelope);
    if (fit.size < ENV_BASE_PT) {
      caption.textContent += ` · type reduced to ${fit.size.toFixed(1)}pt to fit`;
    }
    if (fit.overflow > 0) {
      caption.textContent += ' · WARNING: content still overruns the safe area';
    }

    const dayCount = current.months.reduce((sum, month) => sum + month.days.length, 0);
    el.summary.textContent =
      `${current.designator} · ${current.year} · ${dayCount} days · ${dayCount * 2} pairs`;
    document.title = `Authenticator List ${current.designator} — ${current.year}`;
  }

  // 25 characters from a 32-symbol alphabet — 125 bits, drawn from the OS CSPRNG.
  // Deliberately past the point where stretching or guessing matters at all.
  function randomSeed() {
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    const bytes = new Uint8Array(25);
    crypto.getRandomValues(bytes);
    let out = '';
    for (let i = 0; i < bytes.length; i++) {
      if (i > 0 && i % 5 === 0) out += '-';
      // The alphabet is 32 symbols, a divisor of 256, so this is unbiased.
      out += alphabet[bytes[i] % alphabet.length];
    }
    return out;
  }

  function download() {
    if (!current) return;
    const text = toText(current.months, current.year, current.designator);
    const url = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = `authenticator-list-${current.designator}-${current.year}.txt`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    // Revoking in the same tick can cancel the download in some browsers.
    setTimeout(function revokeDownloadUrl() {
      URL.revokeObjectURL(url);
    }, 1000);
  }

  // ---- wiring -------------------------------------------------------------

  // Mixing two page sizes in one print job is unreliable, so the full run keeps
  // a single letter page box and the envelope-only run swaps it for a #10.
  // The @page margin is read off the same tokens the preview is laid out from,
  // so the safe area cannot drift between what is shown and what is printed.
  //
  // The rule goes in a constructed stylesheet rather than a <style> element,
  // because the CSP allows no inline styles and constructed sheets are exempt.
  // It is created on first use, so a browser without constructable stylesheets
  // loses only envelope-only printing.
  let pageRuleSheet = null;

  function setPageRule(cssText) {
    if (!pageRuleSheet) {
      pageRuleSheet = new CSSStyleSheet();
      document.adoptedStyleSheets = [...document.adoptedStyleSheets, pageRuleSheet];
    }
    pageRuleSheet.replaceSync(cssText);
  }

  function printEnvelopeOnly() {
    const root = getComputedStyle(document.documentElement);
    const cssVar = (name) => root.getPropertyValue(name).trim();
    document.documentElement.classList.add('envelope-only');
    setPageRule(`@page { size: ${cssVar('--env-w')} ${cssVar('--env-h')}; ` +
      `margin: ${cssVar('--env-pad-y')} ${cssVar('--env-pad-x')}; }`);
    window.print();
  }

  function printAll() {
    window.print();
  }

  function resetPrintMode() {
    document.documentElement.classList.remove('envelope-only');
    if (pageRuleSheet) pageRuleSheet.replaceSync('');
  }

  function useRandomSeed() {
    if (!hasWebCrypto()) {
      showError(NO_WEB_CRYPTO_MESSAGE);
      return;
    }
    el.seed.value = randomSeed();
    generate();
  }

  function generateOnEnter(event) {
    if (event.key === 'Enter') {
      event.preventDefault();
      generate();
    }
  }

  window.addEventListener('afterprint', resetPrintMode);
  el.generate.addEventListener('click', generate);
  el.random.addEventListener('click', useRandomSeed);
  el.print.addEventListener('click', printAll);
  el.printEnvelope.addEventListener('click', printEnvelopeOnly);
  el.download.addEventListener('click', download);
  [el.year, el.seed, el.designator].forEach((input) => {
    input.addEventListener('keydown', generateOnEnter);
  });

  // Defaults: the current year, and a fresh random seed. A memorable default
  // such as "DRYAD-2026" would be the first thing anyone guessed, so every load
  // starts from a key nobody else holds. The year, seed and designator fields
  // are all left blank in the markup so there is only one source for each.
  el.year.value = String(new Date().getFullYear());

  if (hasWebCrypto()) {
    el.seed.value = randomSeed();
    generate();
  } else {
    showError(NO_WEB_CRYPTO_MESSAGE);
    el.generate.disabled = true;
  }
})();
